//! Device groups: pair a device once and every device in the group trusts it.
//!
//! Sessions stay pairwise: each connection is still its own post-quantum session between
//! two devices. A group only changes which devices a device is willing to trust.
//!
//! - **Roots** sign. A root is a hybrid key, Ed25519 and ML-DSA-65 (FIPS 204), and both
//!   signatures must verify. It comes from 32 secret bytes: a key file the first installed
//!   app makes when it first pairs ([`RootKey::generate`]), or a security key's PRF output
//!   ([`RootKey::from_prf`], the same YubiKey touch as [`crate::key`]). A security key
//!   can't sign ML-DSA itself, so the device it is touched on derives the root, signs, and
//!   forgets it.
//! - **The root list** ([`Roster`]) is a chain: version 1 names the first roots and makes
//!   the group id, and each later version is signed by a root of the version before. So
//!   adding a YubiKey, or retiring the key file so only the YubiKey remains, is one signed
//!   step that any member checks for itself.
//! - **Member certificates** ([`Cert`]) say "this device key is in the group". A cert is
//!   good while the root that signed it is on the current list. Retiring a root re-signs
//!   the members it had signed with the root doing the retiring, so nobody drops out.
//! - **Revocations** ([`Revoke`]) cut one device off everywhere. They only ever grow, so
//!   any two members merge theirs without conflict, and one signed by a root that has
//!   since retired still stands.
//!
//! All three travel together as a [`Bundle`] of signed statements. Members swap bundles
//! every time they connect ([`exchange`], protocol [`PROTO`]) and keep a copy on the
//! Worker ([`fetch_state`], [`store_state`]), so a device that was off for months picks up
//! the latest list from whichever it reaches first. The Worker can't forge a statement,
//! only hold one back.
//!
//! **Group connections.** A member's group identity is its iroh key ([`Membership::key`]):
//! a cert names that key, and the QUIC handshake proves the other side holds it. Members
//! find each other through the same Worker lobby as security keys ([`crate::key`]), under
//! a token derived from a group secret every member gets when it joins. The token keeps
//! strangers off the list; the SPAKE2 run on the group secret keeps the Worker out of the
//! middle; the cert check after it is what decides.
//!
//! **Front doors.** Words, invites and security keys still pair two devices as before.
//! Right after, the two swap a [`Hello`]. A member that holds a root signs the newcomer
//! in; one without a root hands over the group (the newcomer is *pending* until any root
//! signs it, e.g. a YubiKey touch on either device); two devices with no group make one
//! if either is an installed app that allows it. Pairing works exactly as before when
//! neither side has or wants a group.
use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use hkdf::Hkdf;
use iroh::{EndpointId, SecretKey};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature as PqSignature, Signer, Verifier};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{KeyIdentity, Options, Session, invite::Knock, platform};

/// The protocol members swap [`Hello`]s on, on every connection.
pub const PROTO: &str = "hp2p/group";
/// Signed bytes start with this, so a group signature can't be taken for anything else.
const DOMAIN: &[u8] = b"hp2p-group-v1\0";
/// Separates a security key's root from everything [`crate::key`] derives from the same
/// PRF output.
const PRF_SALT: &[u8] = b"hp2p-group-root-v1";
/// Most roots a group lists.
pub const MAX_ROOTS: usize = 8;
/// Longest [`Hello`] or bundle accepted from a peer.
const MAX_MESSAGE: usize = 4 << 20;
/// How long a peer gets to answer a hello before the connection carries on without it.
pub const HELLO_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

fn b64(b: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(b)
}
fn unb64(s: &str) -> Result<Vec<u8>> {
    data_encoding::BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| anyhow!("bad base64"))
}
fn now_secs() -> u64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn expand(ikm: &[u8], salt: Option<&[u8]>, info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm).expand(info.as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
    out
}

// ---------- keys and signatures ----------

/// A root's public half: an Ed25519 key (hex) and an ML-DSA-65 key (base64url).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootPub {
    pub ed: String,
    pub pq: String,
}

/// Both signatures over one statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSig {
    pub ed: String,
    pub pq: String,
}

impl RootPub {
    /// A short id for the root: the first 8 bytes of BLAKE3 over both keys, in hex.
    pub fn id(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(self.ed.as_bytes());
        h.update(b".");
        h.update(self.pq.as_bytes());
        hex::encode(&h.finalize().as_bytes()[..8])
    }

    /// Whether both signatures in `sig` are this root's over `body`.
    pub fn verify(&self, body: &str, sig: &HybridSig) -> bool {
        self.verify_inner(body, sig).is_ok()
    }

    fn verify_inner(&self, body: &str, sig: &HybridSig) -> Result<()> {
        let msg = [DOMAIN, body.as_bytes()].concat();
        let ed: [u8; 32] = hex::decode(&self.ed)?.try_into().map_err(|_| anyhow!("bad key"))?;
        let ed = iroh::PublicKey::from_bytes(&ed)?;
        let es: [u8; 64] = unb64(&sig.ed)?.try_into().map_err(|_| anyhow!("bad signature"))?;
        ed.verify(&msg, &iroh::Signature::from_bytes(&es)).map_err(|_| anyhow!("Ed25519 signature doesn't verify"))?;
        let pk = unb64(&self.pq)?;
        let pk = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice()).map_err(|_| anyhow!("bad ML-DSA key"))?;
        let pk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk);
        let ps = PqSignature::<MlDsa65>::try_from(unb64(&sig.pq)?.as_slice()).map_err(|_| anyhow!("bad ML-DSA signature"))?;
        pk.verify(&msg, &ps).map_err(|_| anyhow!("ML-DSA signature doesn't verify"))?;
        Ok(())
    }
}

/// A root's secret: 32 bytes that make both its Ed25519 and its ML-DSA-65 keys. Store it
/// like a password, or don't store it at all (a security key gives it again on a touch).
#[derive(Clone)]
pub struct RootKey {
    seed: [u8; 32],
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootKey").field("id", &self.public().id()).finish_non_exhaustive()
    }
}

impl RootKey {
    /// A new random root (a key file's).
    pub fn generate() -> Self {
        Self { seed: rand::random() }
    }
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }
    /// From hex, as [`RootKey::to_hex`] wrote it.
    pub fn from_hex(s: &str) -> Result<Self> {
        let b: [u8; 32] = hex::decode(s.trim())?.try_into().map_err(|_| anyhow!("a root key is 32 bytes"))?;
        Ok(Self { seed: b })
    }
    pub fn to_hex(&self) -> String {
        hex::encode(self.seed)
    }
    /// From the 32 bytes a security key's PRF gave ([`crate::key::fido2::derive`], or
    /// WebAuthn `prf` with [`crate::key::PRF_INPUT`]). The same key on any device.
    pub fn from_prf(prf: &[u8]) -> Result<Self> {
        if prf.len() != 32 || prf.iter().all(|b| *b == 0) {
            bail!("the security key gave no usable secret");
        }
        Ok(Self { seed: expand(prf, Some(PRF_SALT), "root") })
    }

    fn ed(&self) -> SecretKey {
        SecretKey::from_bytes(&expand(&self.seed, None, "hp2p-group ed25519"))
    }
    fn pq(&self) -> ml_dsa::SigningKey<MlDsa65> {
        let xi = expand(&self.seed, None, "hp2p-group ml-dsa-65");
        ml_dsa::SigningKey::<MlDsa65>::from_seed(&xi.into())
    }

    pub fn public(&self) -> RootPub {
        use ml_dsa::signature::Keypair;
        RootPub { ed: hex::encode(self.ed().public().as_bytes()), pq: b64(&self.pq().verifying_key().encode()) }
    }

    fn sign(&self, body: &str) -> Signed {
        let msg = [DOMAIN, body.as_bytes()].concat();
        let ed = self.ed().sign(&msg).to_bytes();
        let pq: PqSignature<MlDsa65> = self.pq().sign(&msg);
        Signed { body: body.to_string(), by: self.public().id(), sig: HybridSig { ed: b64(&ed), pq: b64(&pq.encode()) } }
    }
}

// ---------- statements ----------

/// What made a root, so a person can tell them apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Root {
    pub key: RootPub,
    /// "laptop key file", "YubiKey 5C"...
    pub label: String,
    /// `"file"` or `"security-key"`.
    pub kind: String,
}

/// The group's roots at one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    pub group: String,
    pub version: u64,
    pub roots: Vec<Root>,
    pub at: u64,
}

/// "This device key is a member", signed by a root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cert {
    pub group: String,
    /// The member's iroh endpoint id (hex).
    pub member: String,
    pub name: String,
    #[serde(default)]
    pub browser: bool,
    pub at: u64,
    /// Unix seconds; none means it lasts until revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

/// "This device key is out", signed by a root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoke {
    pub group: String,
    pub member: String,
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Body {
    Roster(Roster),
    Cert(Cert),
    Revoke(Revoke),
}

/// A statement as signed: the JSON body exactly as the root signed it, the root's id, and
/// both signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub body: String,
    pub by: String,
    pub sig: HybridSig,
}

impl Signed {
    fn body(&self) -> Result<Body> {
        serde_json::from_str(&self.body).context("unreadable group statement")
    }
}

fn sign_body(root: &RootKey, body: Body) -> Signed {
    root.sign(&serde_json::to_string(&body).expect("statements serialize"))
}

/// The group id version 1 of the root list makes: the first 16 bytes of BLAKE3 over its
/// roots, in hex.
fn group_id(roots: &[Root]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"hp2p-group-id-v1");
    for r in roots {
        h.update(r.key.ed.as_bytes());
        h.update(b".");
        h.update(r.key.pq.as_bytes());
        h.update(b";");
    }
    hex::encode(&h.finalize().as_bytes()[..16])
}

/// A device id in the group's Worker lobby: the first 8 bytes of its key, in hex.
pub fn device_id(member: &str) -> String {
    member.chars().take(16).collect()
}

/// Everything a group says: its root list (every version), member certs and revocations.
/// Only signed statements, so anyone may carry it; [`Bundle::verify`] checks it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub rosters: Vec<Signed>,
    #[serde(default)]
    pub certs: Vec<Signed>,
    #[serde(default)]
    pub revoked: Vec<Signed>,
}

/// A bundle after checking: what it means now.
#[derive(Debug, Clone)]
pub struct State {
    pub group: String,
    pub roster: Roster,
    /// Good certs by member key: signed by a root on the current list, not revoked, not
    /// expired.
    pub members: BTreeMap<String, Cert>,
    /// Revoked member keys, with when.
    pub revoked: BTreeMap<String, u64>,
    /// The checked bundle, with anything that no longer counts dropped.
    pub bundle: Bundle,
}

impl State {
    pub fn is_root(&self, id: &str) -> bool {
        self.roster.roots.iter().any(|r| r.key.id() == id)
    }
    /// The member's cert, if it is one now.
    pub fn member(&self, member: &str) -> Option<&Cert> {
        self.members.get(member)
    }
}

impl Bundle {
    /// Check every signature. `group`, when given, is the group this must be.
    pub fn verify(&self, group: Option<&str>) -> Result<State> {
        // The root list, version by version.
        let mut chain: Vec<Roster> = Vec::new();
        let mut ever: Vec<RootPub> = Vec::new();
        for (i, s) in self.rosters.iter().enumerate() {
            let Body::Roster(r) = s.body()? else { bail!("not a root list") };
            if r.version != i as u64 + 1 {
                bail!("root list versions out of order");
            }
            if r.roots.is_empty() || r.roots.len() > MAX_ROOTS {
                bail!("a root list has 1 to {MAX_ROOTS} roots");
            }
            let signers = if i == 0 {
                if r.group != group_id(&r.roots) {
                    bail!("the first root list doesn't make its group id");
                }
                &r.roots
            } else {
                if r.group != chain[0].group {
                    bail!("a root list for another group");
                }
                &chain[i - 1].roots
            };
            let signer = signers.iter().find(|x| x.key.id() == s.by).ok_or_else(|| anyhow!("root list v{} signed by a root that wasn't on the list", r.version))?;
            if !signer.key.verify(&s.body, &s.sig) {
                bail!("root list v{} has a bad signature", r.version);
            }
            for x in &r.roots {
                if !ever.contains(&x.key) {
                    ever.push(x.key.clone());
                }
            }
            chain.push(r);
        }
        let roster = chain.last().cloned().ok_or_else(|| anyhow!("no root list"))?;
        let gid = chain[0].group.clone();
        if let Some(g) = group
            && g != gid
        {
            bail!("a bundle for another group");
        }
        // Revocations: any root the group ever had.
        let mut revoked = BTreeMap::new();
        let mut kept_rev = Vec::new();
        for s in &self.revoked {
            let Ok(Body::Revoke(r)) = s.body() else { continue };
            let Some(k) = ever.iter().find(|k| k.id() == s.by) else { continue };
            if r.group != gid || !k.verify(&s.body, &s.sig) || revoked.contains_key(&r.member) {
                continue;
            }
            revoked.insert(r.member.clone(), r.at);
            kept_rev.push(s.clone());
        }
        // Certs: a root on the current list, and the newest per member.
        let now = now_secs();
        let mut members: BTreeMap<String, (Cert, Signed)> = BTreeMap::new();
        for s in &self.certs {
            let Ok(Body::Cert(c)) = s.body() else { continue };
            let Some(root) = roster.roots.iter().find(|x| x.key.id() == s.by) else { continue };
            if c.group != gid || revoked.contains_key(&c.member) || c.expires.is_some_and(|e| e <= now) {
                continue;
            }
            if members.get(&c.member).is_some_and(|(o, _)| o.at >= c.at) {
                continue;
            }
            if !root.key.verify(&s.body, &s.sig) {
                continue;
            }
            members.insert(c.member.clone(), (c, s.clone()));
        }
        let bundle = Bundle {
            rosters: self.rosters.clone(),
            certs: members.values().map(|(_, s)| s.clone()).collect(),
            revoked: kept_rev,
        };
        Ok(State { group: gid, roster, members: members.into_iter().map(|(k, (c, _))| (k, c)).collect(), revoked, bundle })
    }

    /// The group id, without checking anything.
    pub fn group(&self) -> Option<String> {
        let s = self.rosters.first()?;
        match s.body().ok()? {
            Body::Roster(r) => Some(r.group),
            _ => None,
        }
    }

    /// Merge `other` into this one. Returns whether anything changed. `other` must be the
    /// same group and check out. Root lists: the longer chain wins when it extends this
    /// one; a chain that forks from this one is ignored (this device keeps the list it
    /// had, and says so).
    pub fn merge(&mut self, other: &Bundle) -> Result<bool> {
        let mine = self.verify(None)?;
        let theirs = other.verify(Some(&mine.group))?;
        let mut rosters = self.rosters.clone();
        let (short, long) = if other.rosters.len() > rosters.len() { (&rosters, &other.rosters) } else { (&other.rosters, &rosters) };
        if long[..short.len()] != short[..] {
            tracing::warn!("group {}: another device has a different root list; keeping this one", mine.group);
        } else if other.rosters.len() > rosters.len() {
            rosters = other.rosters.clone();
        }
        let mut certs = self.certs.clone();
        certs.extend(theirs.bundle.certs.iter().filter(|c| !self.certs.contains(c)).cloned());
        let mut revoked = self.revoked.clone();
        revoked.extend(theirs.bundle.revoked.iter().filter(|c| !self.revoked.contains(c)).cloned());
        let merged = Bundle { rosters, certs, revoked }.verify(Some(&mine.group))?.bundle;
        let changed = merged != *self;
        *self = merged;
        Ok(changed)
    }
}

// ---------- a device's membership ----------

/// What a device keeps of its group: the group secret, its own group key and the bundle.
/// Holds secrets: store it like a pairing. Roots are kept apart from it ([`RootKey`]).
#[derive(Clone, Serialize, Deserialize)]
pub struct Membership {
    /// Worker base URL the group's lobby is on.
    pub worker: String,
    /// The group secret (hex), shared by members: the Worker token and the SPAKE2
    /// password come from it.
    secret: String,
    /// This device's group key (hex iroh secret key). Its public half is what certs name.
    key: String,
    /// What other members see this device as.
    pub name: String,
    pub bundle: Bundle,
    /// The app this device runs for the group, when not the hp2p daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Protocols other members may open here (None: all). Local policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
    #[serde(default)]
    pub browser: bool,
}

impl std::fmt::Debug for Membership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Membership").field("group", &self.bundle.group()).field("me", &self.me().to_string()).field("name", &self.name).finish_non_exhaustive()
    }
}

/// What a member hands a device it lets in: the group secret and the bundle (with the
/// newcomer's cert, when the member could sign one). Sent only inside a session.
#[derive(Clone, Serialize, Deserialize)]
pub struct Offer {
    pub worker: String,
    secret: String,
    pub bundle: Bundle,
}

impl Membership {
    /// Start a group with `root` as its one root, with this device (group key `key`) its
    /// first member.
    pub fn create(worker: &str, name: &str, key: &SecretKey, root: &RootKey, label: &str, kind: &str, browser: bool) -> Result<Self> {
        let roots = vec![Root { key: root.public(), label: label.to_string(), kind: kind.to_string() }];
        let group = group_id(&roots);
        let roster = sign_body(root, Body::Roster(Roster { group, version: 1, roots, at: now_secs() }));
        let mut m = Self {
            worker: worker.trim_end_matches('/').to_string(),
            secret: hex::encode(rand::random::<[u8; 32]>()),
            key: hex::encode(key.to_bytes()),
            name: name.to_string(),
            bundle: Bundle { rosters: vec![roster], certs: vec![], revoked: vec![] },
            app: None,
            grants: None,
            browser,
        };
        let me = m.me().to_string();
        m.admit(root, &me, name, browser)?;
        Ok(m)
    }

    /// Join with what a member offered. This device's cert may come later (pending).
    pub fn join(offer: Offer, name: &str, key: &SecretKey, browser: bool) -> Result<Self> {
        let state = offer.bundle.verify(None)?;
        if hex::decode(&offer.secret).map(|s| s.len()).unwrap_or(0) != 32 {
            bail!("bad group secret");
        }
        let me = key.public().to_string();
        if state.revoked.contains_key(&me) {
            bail!("this device was taken out of that group");
        }
        Ok(Self {
            worker: offer.worker.trim_end_matches('/').to_string(),
            secret: offer.secret,
            key: hex::encode(key.to_bytes()),
            name: name.to_string(),
            bundle: state.bundle,
            app: None,
            grants: None,
            browser,
        })
    }

    pub fn offer(&self) -> Offer {
        Offer { worker: self.worker.clone(), secret: self.secret.clone(), bundle: self.bundle.clone() }
    }

    /// This device's group key.
    pub fn key(&self) -> SecretKey {
        let b: [u8; 32] = hex::decode(&self.key).ok().and_then(|b| b.try_into().ok()).unwrap_or([0; 32]);
        SecretKey::from_bytes(&b)
    }
    /// This device's id in certs: its group key's public half.
    pub fn me(&self) -> EndpointId {
        self.key().public()
    }
    pub fn group(&self) -> String {
        self.bundle.group().unwrap_or_default()
    }
    pub fn state(&self) -> Result<State> {
        self.bundle.verify(None)
    }
    /// Whether this device has a cert yet (a pending member doesn't).
    pub fn certified(&self) -> bool {
        self.state().is_ok_and(|s| s.members.contains_key(&self.me().to_string()))
    }
    /// Whether a root revoked this device.
    pub fn revoked(&self) -> bool {
        self.state().is_ok_and(|s| s.revoked.contains_key(&self.me().to_string()))
    }

    fn signer(&self, root: &RootKey) -> Result<State> {
        let st = self.state()?;
        if !st.is_root(&root.public().id()) {
            bail!("that key isn't one of this group's roots");
        }
        Ok(st)
    }

    /// Sign `member` (a device's group key, hex) into the group with `root`.
    pub fn admit(&mut self, root: &RootKey, member: &str, name: &str, browser: bool) -> Result<()> {
        let st = self.signer(root)?;
        let _: EndpointId = member.parse().context("not a device key")?;
        if st.revoked.contains_key(member) {
            bail!("that device was revoked; it needs a new key to come back");
        }
        let name: String = name.chars().filter(|c| !c.is_control()).take(crate::key::MAX_NAME).collect();
        let c = Cert { group: st.group, member: member.to_string(), name, browser, at: now_secs().max(st.members.get(member).map(|c| c.at + 1).unwrap_or(0)), expires: None };
        self.bundle.certs.push(sign_body(root, Body::Cert(c)));
        self.bundle = self.bundle.verify(None)?.bundle;
        Ok(())
    }

    /// Cut `member` off everywhere. Its cert stops counting the moment a member sees this.
    pub fn revoke(&mut self, root: &RootKey, member: &str) -> Result<()> {
        let st = self.signer(root)?;
        if st.revoked.contains_key(member) {
            return Ok(());
        }
        self.bundle.revoked.push(sign_body(root, Body::Revoke(Revoke { group: st.group, member: member.to_string(), at: now_secs() })));
        self.bundle = self.bundle.verify(None)?.bundle;
        Ok(())
    }

    fn next_roster(&mut self, signer: &RootKey, roots: Vec<Root>) -> Result<()> {
        let st = self.signer(signer)?;
        if roots.is_empty() || roots.len() > MAX_ROOTS {
            bail!("a group has 1 to {MAX_ROOTS} roots");
        }
        let r = Roster { group: st.group, version: st.roster.version + 1, roots, at: now_secs() };
        self.bundle.rosters.push(sign_body(signer, Body::Roster(r)));
        Ok(())
    }

    /// Add `new` as a root, signed by `signer` (a root already).
    pub fn add_root(&mut self, signer: &RootKey, new: RootPub, label: &str, kind: &str) -> Result<()> {
        let st = self.signer(signer)?;
        if st.is_root(&new.id()) {
            bail!("that's a root already");
        }
        let mut roots = st.roster.roots.clone();
        roots.push(Root { key: new, label: label.to_string(), kind: kind.to_string() });
        self.next_roster(signer, roots)?;
        self.bundle = self.bundle.verify(None)?.bundle;
        Ok(())
    }

    /// Retire root `id` (e.g. the key file, so only a YubiKey remains). `signer` must be
    /// another root: it re-signs every member the retired root had signed, so they stay.
    pub fn retire_root(&mut self, signer: &RootKey, id: &str) -> Result<()> {
        let st = self.signer(signer)?;
        if signer.public().id() == id {
            bail!("a root can't retire itself: sign with another root");
        }
        if !st.is_root(id) {
            bail!("no root {id} in this group");
        }
        let roots: Vec<Root> = st.roster.roots.iter().filter(|r| r.key.id() != id).cloned().collect();
        let resign: Vec<Cert> = st.bundle.certs.iter().filter(|s| s.by == id).filter_map(|s| match s.body() {
            Ok(Body::Cert(c)) => Some(c),
            _ => None,
        }).collect();
        self.next_roster(signer, roots)?;
        for mut c in resign {
            c.at += 1;
            self.bundle.certs.push(sign_body(signer, Body::Cert(c)));
        }
        self.bundle = self.bundle.verify(None)?.bundle;
        Ok(())
    }

    /// Merge a bundle from another member or the Worker; whether anything changed.
    pub fn merge(&mut self, other: &Bundle) -> Result<bool> {
        self.bundle.merge(other)
    }

    /// The Worker lobby identity: the same lobby, list and knock as security keys use,
    /// under this group's secret, with this device's id.
    pub fn lobby_identity(&self) -> KeyIdentity {
        let secret = hex::decode(&self.secret).unwrap_or_default();
        let mut id = KeyIdentity::from_prf(&self.worker, "", &expand(&secret, Some(b"hp2p-group-lobby"), "lobby"))
            .expect("a derived 32-byte secret is accepted");
        id.device = Some(device_id(&self.me().to_string()));
        id.name = Some(self.name.clone());
        id.grants = self.grants.clone();
        id.app = self.app.clone();
        id
    }

    fn opts(&self, base: &Options) -> Options {
        let mut o = base.clone();
        o.worker = self.worker.clone();
        o.secret_key = Some(self.key());
        o
    }
}

// ---------- hellos: what two devices say about groups right after they connect ----------

/// What a device says about its group on every connection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hello {
    /// This device's group key (hex), whether or not it's in a group yet.
    pub member: String,
    pub name: String,
    #[serde(default)]
    pub browser: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<Bundle>,
    /// It holds a root and will sign a newcomer in.
    #[serde(default)]
    pub can_sign: bool,
    /// With no group, it makes one when it pairs with another device that has none.
    #[serde(default)]
    pub auto: bool,
    /// With no group, it joins one when a member offers.
    #[serde(default)]
    pub wants: bool,
}

/// What this device brings to a hello.
pub struct Local {
    /// Its group, if any. Changed in place by [`exchange`].
    pub membership: Option<Membership>,
    /// Its group key: kept across groups and pairings, so certs can name it.
    pub key: SecretKey,
    pub name: String,
    pub browser: bool,
    /// Roots it holds, to sign newcomers with.
    pub roots: Vec<RootKey>,
    /// With no group: make one (with a new key file root) when the other device has none.
    pub auto: bool,
    /// With no group: join one a member offers.
    pub wants: bool,
    /// The Worker a new group's lobby goes on.
    pub worker: String,
}

impl Local {
    /// A copy to run a hello with (the caller merges what it learned back).
    pub fn clone_for_hello(&self) -> Local {
        Local {
            membership: self.membership.clone(),
            key: self.key.clone(),
            name: self.name.clone(),
            browser: self.browser,
            roots: self.roots.clone(),
            auto: self.auto,
            wants: self.wants,
            worker: self.worker.clone(),
        }
    }
}

/// What came of a hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Neither side had a group to share, or they're in different ones.
    Nothing,
    /// Both in the same group; the bundles merged. `changed`: this side learned something.
    Synced { changed: bool },
    /// This device let the other in; `signed` when it could sign its cert too.
    Offered { signed: bool },
    /// This device joined the other's group (certified, or pending a root).
    Joined { certified: bool },
    /// This device made a group (`root` is its new key file: save it) and let the other in.
    Created { root: String },
}

#[derive(Debug, PartialEq, Eq)]
enum Plan {
    Nothing,
    Sync,
    Offer,
    Await,
    Create,
}

fn plan(me: &Hello, them: &Hello) -> Plan {
    match (&me.group, &them.group) {
        (Some(a), Some(b)) if a == b => Plan::Sync,
        (Some(_), Some(_)) => Plan::Nothing,
        (Some(_), None) if them.wants => Plan::Offer,
        (None, Some(_)) if me.wants => Plan::Await,
        (None, None) => {
            // Exactly one side makes the group: the one that may, or the lower key if both.
            let i_make = me.auto && them.wants && (!them.auto || me.member < them.member);
            let they_make = them.auto && me.wants && (!me.auto || them.member < me.member);
            if i_make {
                Plan::Create
            } else if they_make {
                Plan::Await
            } else {
                Plan::Nothing
            }
        }
        _ => Plan::Nothing,
    }
}

/// The other side is no member of this device's group: revoked, or not signed in.
#[derive(Debug, Clone)]
pub struct NotMember(pub String);
impl std::fmt::Display for NotMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for NotMember {}
/// Whether `e` says the other device is out of the group (drop its pairing).
pub fn is_not_member(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<NotMember>())
}

async fn write_msg<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, v: &impl Serialize) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let b = serde_json::to_vec(v)?;
    w.write_all(&(b.len() as u32).to_be_bytes()).await?;
    w.write_all(&b).await?;
    Ok(())
}

async fn read_msg<R: tokio::io::AsyncRead + Unpin, T: serde::de::DeserializeOwned>(r: &mut R) -> Result<T> {
    use tokio::io::AsyncReadExt;
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.context("the other device closed the group stream")?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_MESSAGE {
        bail!("group message too large");
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).await?;
    Ok(serde_json::from_slice(&b)?)
}

/// This device's hello.
pub fn hello(local: &Local) -> Hello {
    let m = local.membership.as_ref();
    let can_sign = m.and_then(|m| m.state().ok()).is_some_and(|st| local.roots.iter().any(|r| st.is_root(&r.public().id())));
    Hello {
        member: m.map(|m| m.me()).unwrap_or_else(|| local.key.public()).to_string(),
        name: local.name.clone(),
        browser: local.browser,
        group: m.map(|m| m.group()),
        bundle: m.map(|m| m.bundle.clone()),
        can_sign,
        auto: local.auto && local.wants && !local.browser,
        wants: local.wants,
    }
}

/// Swap hellos on a [`PROTO`] stream and act on them: merge, let the other in, or join.
///
/// `group_peer`: the other side's session key, when this is a group connection (made
/// through the group lobby). Then it must be a member, with a cert for exactly that key;
/// anything else is [`NotMember`]. On other connections (a pairing by words, an invite,
/// a security key), a member the group revoked is [`NotMember`] too, so a pairing with it
/// is dropped everywhere.
pub async fn exchange<W, R>(send: &mut W, recv: &mut R, local: &mut Local, group_peer: Option<EndpointId>) -> Result<(Outcome, Hello)>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: tokio::io::AsyncRead + Unpin,
{
    let mine = hello(local);
    write_msg(send, &mine).await?;
    let theirs: Hello = read_msg(recv).await?;
    let _: EndpointId = theirs.member.parse().context("the other device sent a bad group key")?;
    let outcome = match plan(&mine, &theirs) {
        Plan::Nothing => {
            if let Some(p) = group_peer {
                return Err(NotMember(format!("{} isn't in this group", p.fmt_short())).into());
            }
            Outcome::Nothing
        }
        Plan::Sync => {
            let m = local.membership.as_mut().expect("in a group");
            let changed = match &theirs.bundle {
                Some(b) => m.merge(b).unwrap_or_else(|e| {
                    tracing::warn!("group: the other device's bundle didn't check out: {e:#}");
                    false
                }),
                None => false,
            };
            let st = m.state()?;
            if st.revoked.contains_key(&theirs.member) {
                return Err(NotMember(format!("{} was revoked from the group", theirs.name)).into());
            }
            if let Some(p) = group_peer
                && (p.to_string() != theirs.member || !st.members.contains_key(&theirs.member))
            {
                return Err(NotMember(format!("{} has no cert in this group", theirs.name)).into());
            }
            Outcome::Synced { changed }
        }
        Plan::Offer | Plan::Create => {
            let mut root_made = None;
            if local.membership.is_none() {
                let root = RootKey::generate();
                let label = format!("{} key file", local.name);
                local.membership = Some(Membership::create(&local.worker, &local.name, &local.key, &root, &label, "file", local.browser)?);
                root_made = Some(root.to_hex());
                local.roots.push(root);
            }
            let m = local.membership.as_mut().expect("in a group");
            let st = m.state()?;
            if st.revoked.contains_key(&theirs.member) {
                write_msg(send, &None::<Offer>).await?;
                return Err(NotMember(format!("{} was revoked from the group", theirs.name)).into());
            }
            let signer = local.roots.iter().find(|r| st.is_root(&r.public().id())).cloned();
            let signed = match &signer {
                Some(r) => m.admit(r, &theirs.member, &theirs.name, theirs.browser).is_ok(),
                None => false,
            };
            write_msg(send, &Some(m.offer())).await?;
            match root_made {
                Some(root) => Outcome::Created { root },
                None => Outcome::Offered { signed },
            }
        }
        Plan::Await => {
            let offer: Option<Offer> = read_msg(recv).await?;
            let offer = offer.ok_or_else(|| anyhow!("the other device didn't let this one into its group"))?;
            let m = Membership::join(offer, &local.name, &local.key, local.browser)?;
            let certified = m.certified();
            local.membership = Some(m);
            Outcome::Joined { certified }
        }
    };
    Ok((outcome, theirs))
}

/// Run [`exchange`] over a session: the side that dialed opens the stream (`open`), the
/// other passes the stream it accepted.
pub async fn exchange_on(session: &Session, local: &mut Local, group_peer: Option<EndpointId>) -> Result<(Outcome, Hello)> {
    let (mut send, mut recv) = if session.role == "join" {
        session.open_proto(PROTO).await?
    } else {
        loop {
            match crate::session::timeout(HELLO_WAIT, session.accept_proto()).await {
                Some(Some((p, s, r))) if p == PROTO => break (s, r),
                Some(Some(_)) => continue,
                Some(None) => bail!("the session closed"),
                None => bail!("the other device didn't say hello about groups"),
            }
        }
    };
    let r = crate::session::timeout(HELLO_WAIT, exchange(&mut send, &mut recv, local, group_peer))
        .await
        .ok_or_else(|| anyhow!("the other device didn't finish the group hello"))?;
    let _ = send.finish();
    r
}

// ---------- the Worker: lobby, listing, and a copy of the bundle ----------

/// The group's devices on the Worker (online ones first).
pub async fn devices(opts: &Options, m: &Membership) -> Result<Vec<crate::key::KeyDevice>> {
    crate::key::devices(&m.opts(opts), &m.lobby_identity()).await
}

/// This member's lobby: other members' knocks arrive here.
pub fn lobby(opts: &Options, m: &Membership) -> Result<crate::Lobby> {
    crate::key::lobby(&m.opts(opts), &m.lobby_identity())
}

/// Connect to member `dev` (its lobby id): knock, run SPAKE2 on the group secret with
/// this device's group key, then swap hellos. Errors with [`NotMember`] unless the other
/// side has a good cert for the key it connected with.
pub async fn connect(opts: Options, local: &mut Local, dev: &str) -> Result<(Session, Outcome, Hello)> {
    let m = local.membership.as_ref().ok_or_else(|| anyhow!("this device isn't in a group"))?;
    let mut s = Box::pin(crate::key::connect(m.opts(&opts), &m.lobby_identity(), dev, false)).await?;
    s.set_key_device(None);
    let peer = s.peer;
    match exchange_on(&s, local, Some(peer)).await {
        Ok((o, h)) => Ok((s, o, h)),
        Err(e) => {
            s.close().await;
            Err(e)
        }
    }
}

/// The member side of a knock on this device's lobby.
pub async fn answer(opts: &Options, local: &mut Local, knock: &Knock) -> Result<(Session, Outcome, Hello)> {
    let m = local.membership.as_ref().ok_or_else(|| anyhow!("this device isn't in a group"))?;
    let mut s = Box::pin(crate::key::answer(&m.opts(opts), &m.lobby_identity(), knock)).await?;
    s.set_key_device(None);
    let peer = s.peer;
    match exchange_on(&s, local, Some(peer)).await {
        Ok((o, h)) => Ok((s, o, h)),
        Err(e) => {
            s.close().await;
            Err(e)
        }
    }
}

fn state_url(o: &Options, m: &Membership) -> String {
    let id = m.lobby_identity();
    format!("{}/key/{}/state?token={}", o.base(), id.group(), id.token())
}

/// Merge the copy of the bundle the Worker keeps. Whether anything changed here.
pub async fn fetch_state(opts: &Options, m: &mut Membership) -> Result<bool> {
    let o = m.opts(opts);
    crate::session::use_proxy(&o);
    let b = match platform::http_get_bytes(&state_url(&o, m)).await {
        Ok(b) => b,
        Err(e) if format!("{e:#}").contains(": 404") => return Ok(false),
        Err(e) => return Err(e),
    };
    if b.is_empty() {
        return Ok(false);
    }
    let theirs: Bundle = serde_json::from_slice(&b).context("the Worker's copy of the group")?;
    m.merge(&theirs)
}

/// Give the Worker this member's bundle, merged with the copy it had, so a device that
/// comes back later finds the newest list there.
pub async fn store_state(opts: &Options, m: &mut Membership) -> Result<()> {
    let _ = fetch_state(opts, m).await;
    let o = m.opts(opts);
    platform::http_post_bytes(&state_url(&o, m), serde_json::to_vec(&m.bundle)?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member() -> SecretKey {
        SecretKey::generate()
    }

    #[test]
    fn hybrid_signatures_need_both_halves() {
        let r = RootKey::generate();
        let s = r.sign("hello");
        assert!(r.public().verify("hello", &s.sig));
        assert!(!r.public().verify("hellO", &s.sig));
        let other = RootKey::generate().sign("hello");
        let mixed = HybridSig { ed: s.sig.ed.clone(), pq: other.sig.pq.clone() };
        assert!(!r.public().verify("hello", &mixed), "a good Ed25519 half alone isn't enough");
        let mixed = HybridSig { ed: other.sig.ed.clone(), pq: s.sig.pq.clone() };
        assert!(!r.public().verify("hello", &mixed), "a good ML-DSA half alone isn't enough");
        // A seed makes the same keys every time; a PRF output makes a root apart from it.
        assert_eq!(RootKey::from_seed(r.seed).public(), r.public());
        assert_eq!(RootKey::from_prf(&[3; 32]).unwrap().public(), RootKey::from_prf(&[3; 32]).unwrap().public());
        assert_ne!(RootKey::from_prf(&[3; 32]).unwrap().seed, [3; 32]);
        assert!(RootKey::from_prf(&[0; 32]).is_err());
    }

    #[test]
    fn members_roots_and_revocations() {
        let file = RootKey::generate();
        let (ka, kb, kc) = (member(), member(), member());
        let mut a = Membership::create("https://w", "laptop", &ka, &file, "laptop key file", "file", false).unwrap();
        let g = a.group();
        assert_eq!(g.len(), 32);
        assert!(a.certified());
        // B joins through A: pending, then signed.
        let mut b = Membership::join(a.offer(), "phone", &kb, true).unwrap();
        assert!(!b.certified());
        a.admit(&file, &kb.public().to_string(), "phone", true).unwrap();
        assert!(b.merge(&a.bundle).unwrap());
        assert!(b.certified());
        assert!(!b.merge(&a.bundle).unwrap(), "nothing new the second time");

        // A YubiKey joins as a second root; then the key file retires, and B stays in.
        let yubi = RootKey::from_prf(&[7; 32]).unwrap();
        a.add_root(&file, yubi.public(), "YubiKey", "security-key").unwrap();
        assert!(a.retire_root(&yubi, &yubi.public().id()).is_err(), "a root can't retire itself");
        a.retire_root(&yubi, &file.public().id()).unwrap();
        let st = a.state().unwrap();
        assert_eq!(st.roster.version, 3);
        assert_eq!(st.roster.roots.len(), 1);
        assert!(st.members.contains_key(&kb.public().to_string()), "re-signed by the YubiKey");
        assert!(a.admit(&file, &kc.public().to_string(), "x", false).is_err(), "the retired key file can't sign");

        // B was offline for all that: it catches up from A's bundle in one merge.
        assert!(b.merge(&a.bundle).unwrap());
        assert_eq!(b.state().unwrap().roster.version, 3);
        assert!(b.certified());

        // A cert the retired key file signs later doesn't count anywhere.
        let mut forged = b.bundle.clone();
        forged.certs.push(sign_body(&file, Body::Cert(Cert { group: g.clone(), member: kc.public().to_string(), name: "evil".into(), browser: false, at: now_secs(), expires: None })));
        assert!(!forged.verify(None).unwrap().members.contains_key(&kc.public().to_string()));
        // Neither does a root list it signs.
        let mut fork = a.bundle.clone();
        let roster = Roster { group: g.clone(), version: 4, roots: vec![Root { key: file.public(), label: "x".into(), kind: "file".into() }], at: 0 };
        fork.rosters.push(sign_body(&file, Body::Roster(roster)));
        assert!(fork.verify(None).is_err());

        // Revoke B: A's state drops it, and B learns it was revoked.
        a.revoke(&yubi, &kb.public().to_string()).unwrap();
        assert!(!a.state().unwrap().members.contains_key(&kb.public().to_string()));
        b.merge(&a.bundle).unwrap();
        assert!(b.revoked());
        assert!(a.admit(&yubi, &kb.public().to_string(), "phone", true).is_err(), "revoked keys stay out");

        // Another group's bundle doesn't merge.
        let other = Membership::create("https://w", "x", &member(), &RootKey::generate(), "k", "file", false).unwrap();
        assert!(a.merge(&other.bundle).is_err());
        // Tampering with a body breaks its signature.
        let mut t = a.bundle.clone();
        t.certs[0].body = t.certs[0].body.replace("laptop", "laptoq");
        assert!(t.verify(None).unwrap().members.len() < a.state().unwrap().members.len());
    }

    #[test]
    fn revocations_signed_by_a_retired_root_still_stand() {
        let (file, yubi) = (RootKey::generate(), RootKey::from_prf(&[9; 32]).unwrap());
        let kb = member();
        let mut a = Membership::create("w", "a", &member(), &file, "f", "file", false).unwrap();
        a.admit(&file, &kb.public().to_string(), "b", false).unwrap();
        a.revoke(&file, &kb.public().to_string()).unwrap();
        a.add_root(&file, yubi.public(), "y", "security-key").unwrap();
        a.retire_root(&yubi, &file.public().id()).unwrap();
        assert!(a.state().unwrap().revoked.contains_key(&kb.public().to_string()));
    }

    fn local(auto: bool, browser: bool) -> Local {
        Local { membership: None, key: member(), name: if browser { "browser".into() } else { "app".into() }, browser, roots: vec![], auto, wants: true, worker: "https://w".into() }
    }

    async fn run(a: &mut Local, b: &mut Local) -> (Outcome, Outcome) {
        let (x, y) = tokio::io::duplex(1 << 20);
        let (mut xr, mut xw) = tokio::io::split(x);
        let (mut yr, mut yw) = tokio::io::split(y);
        let (ra, rb) = tokio::join!(exchange(&mut xw, &mut xr, a, None), exchange(&mut yw, &mut yr, b, None));
        (ra.unwrap().0, rb.unwrap().0)
    }

    #[tokio::test]
    async fn first_pairing_makes_a_group_and_later_ones_join_it() {
        // Two apps: exactly one makes the group.
        let (mut a, mut b) = (local(true, false), local(true, false));
        let (oa, ob) = run(&mut a, &mut b).await;
        let (maker, other) = match (&oa, &ob) {
            (Outcome::Created { .. }, Outcome::Joined { certified: true }) => (&a, &b),
            (Outcome::Joined { certified: true }, Outcome::Created { .. }) => (&b, &a),
            x => panic!("{x:?}"),
        };
        assert_eq!(maker.membership.as_ref().unwrap().group(), other.membership.as_ref().unwrap().group());
        assert_eq!(maker.roots.len(), 1);
        let (mut maker, mut other) = (Local { roots: maker.roots.clone(), membership: maker.membership.clone(), ..local(true, false) }, Local { membership: other.membership.clone(), ..local(true, false) });
        maker.key = maker.membership.as_ref().unwrap().key();
        other.key = other.membership.as_ref().unwrap().key();

        // A browser pairs with the member that has no root: it's let in, pending.
        let mut c = local(false, true);
        let (o_other, o_c) = run(&mut other, &mut c).await;
        assert_eq!(o_other, Outcome::Offered { signed: false });
        assert_eq!(o_c, Outcome::Joined { certified: false });
        // A YubiKey isn't a root of this group, so it can't sign the browser in...
        let yubi = RootKey::from_prf(&[5; 32]).unwrap();
        let cm = c.membership.as_mut().unwrap();
        let me = cm.me().to_string();
        assert!(cm.admit(&yubi, &me, "browser", true).is_err());
        // ...until the key file adds it; then a touch on the browser signs it in.
        maker.membership.as_mut().unwrap().add_root(&maker.roots[0], yubi.public(), "YubiKey", "security-key").unwrap();
        let mb = maker.membership.as_ref().unwrap().bundle.clone();
        cm.merge(&mb).unwrap();
        cm.admit(&yubi, &me, "browser", true).unwrap();
        assert!(cm.certified());

        // Now the maker and the browser meet: they sync, each learns the other's news.
        c.key = c.membership.as_ref().unwrap().key();
        let (o1, o2) = run(&mut maker, &mut c).await;
        assert_eq!(o1, Outcome::Synced { changed: true });
        assert!(matches!(o2, Outcome::Synced { .. }));
        assert!(maker.membership.as_ref().unwrap().state().unwrap().members.contains_key(&me));

        // Revoke the browser: next time they meet, the maker refuses it.
        let root = maker.roots[0].clone();
        maker.membership.as_mut().unwrap().revoke(&root, &me).unwrap();
        let (x, y) = tokio::io::duplex(1 << 20);
        let (mut xr, mut xw) = tokio::io::split(x);
        let (mut yr, mut yw) = tokio::io::split(y);
        let (ra, rb) = tokio::join!(exchange(&mut xw, &mut xr, &mut maker, None), exchange(&mut yw, &mut yr, &mut c, None));
        assert!(is_not_member(&ra.unwrap_err()));
        let _ = rb;
        assert!(c.membership.as_ref().unwrap().revoked(), "the browser learns it was revoked");
    }

    #[tokio::test]
    async fn no_group_wanted_means_nothing_changes() {
        // Two browsers never make a group; a device that doesn't want one isn't put in one.
        let (mut a, mut b) = (local(false, true), local(false, true));
        assert_eq!(run(&mut a, &mut b).await, (Outcome::Nothing, Outcome::Nothing));
        let (mut a, mut b) = (local(true, false), Local { wants: false, ..local(true, false) });
        let (oa, ob) = run(&mut a, &mut b).await;
        // b doesn't want one, so it never joins; a makes one only if b would join.
        assert_eq!(ob, Outcome::Nothing);
        assert_eq!(oa, Outcome::Nothing);
        assert!(b.membership.is_none());
    }

    #[test]
    fn plans_agree_on_both_sides() {
        let h = |m: &str, g: Option<&str>, auto: bool, wants: bool| Hello { member: m.into(), group: g.map(String::from), auto, wants, ..Default::default() };
        let cases = [
            (h("a", None, true, true), h("b", None, true, true)),
            (h("a", None, false, true), h("b", None, true, true)),
            (h("a", Some("g"), false, true), h("b", None, false, true)),
            (h("a", Some("g"), false, true), h("b", Some("g"), false, true)),
            (h("a", Some("g"), false, true), h("b", Some("x"), false, true)),
            (h("a", None, false, true), h("b", None, false, true)),
        ];
        for (x, y) in cases {
            let (p, q) = (plan(&x, &y), plan(&y, &x));
            let ok = matches!(
                (&p, &q),
                (Plan::Create, Plan::Await) | (Plan::Await, Plan::Create) | (Plan::Offer, Plan::Await) | (Plan::Await, Plan::Offer) | (Plan::Sync, Plan::Sync) | (Plan::Nothing, Plan::Nothing)
            );
            assert!(ok, "{x:?} {y:?}: {p:?} {q:?}");
        }
    }
}

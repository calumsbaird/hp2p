//! Security keys: a YubiKey (or any FIDO2 key with `hmac-secret`) as the one thing you
//! carry, so any device you touch it on can reach your other devices.
//!
//! The key holds one discoverable credential for the deployment's relying party (`rp_id`).
//! Its PRF (WebAuthn's `prf` extension, CTAP2's `hmac-secret` underneath) turns a fixed
//! input into 32 secret bytes that are the same on every device, browser or CLI, and that
//! never leave the key without a touch and its PIN. Everything here is derived from them:
//!
//! - `token`: a bearer token the Worker checks (the `group` id is a hash of it), so only
//!   key holders can list the group's devices, keep a lobby there or knock. It keeps
//!   strangers out of the group; it is not what makes a pairing safe.
//! - a SPAKE2 password per device: a knock runs the same pairing as an invite, with
//!   256 bits of secret as the password. The Worker sees the token but never the password,
//!   so it can't pair with anyone, or sit in the middle of a pairing.
//! - a name key: device names are sealed (ChaCha20-Poly1305) before the Worker stores them.
//!
//! A device that *enrolls* keeps the secret (like a pairing's key, in its 0600 state) and
//! a lobby open, so other key holders can pair with it at any time with nobody at it. A
//! *visitor* (a browser on someone else's computer) derives the secret, pairs with the
//! devices it wants, and forgets it.
//!
//! What it protects against, and what not: a device that has seen the secret can pair with
//! your enrolled devices until you move them to a new secret (`generation`), so touch the
//! key only on computers you'd trust with a pairing code. Per-device certificates that the
//! key signs, so one device can be revoked alone, are [`crate::group`], with the key as a
//! root.
use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Options, Session,
    invite::{Knock, Lobby, pair_on},
    platform,
};

/// The PRF input every device evaluates. WebAuthn hashes it into the CTAP salt
/// ([`ctap_salt`]); bump the version to move every device to a new secret.
pub const PRF_INPUT: &str = "hp2p identity v1";
/// The credential's user id, so hp2p finds its own credential among others for the same
/// relying party.
pub const USER_ID: &[u8] = b"hp2p-identity";
/// The credential's user name, as a browser shows it.
pub const USER_NAME: &str = "hp2p";
/// Visitors' entry in [`crate::PairRecord::key_device`].
pub const VISITOR: &str = "visitor";

const HKDF_SALT: &[u8] = b"hp2p-key-v1";
/// Between an app and the device name in a sealed name.
const APP_SEP: char = '\u{1f}';
const NAME_AAD: &[u8] = b"hp2p-key-name";
/// Longest device name the group keeps.
pub const MAX_NAME: usize = 120;

/// What a CTAP2 `hmac-secret` call takes as its salt to give the same output as
/// WebAuthn's `prf` with [`PRF_INPUT`]: `SHA-256("WebAuthn PRF" || 0x00 || input)`.
pub fn ctap_salt() -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WebAuthn PRF\0");
    h.update(PRF_INPUT.as_bytes());
    h.finalize().into()
}

fn now_secs() -> u64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A random 8-byte device id (hex).
fn random_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// The secret a security key gave, and what this device does with it. Holds the secret:
/// store it like a pairing's key.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyIdentity {
    /// Worker base URL.
    pub worker: String,
    /// The WebAuthn relying party the credential is for (e.g. `example.com`).
    pub rp_id: String,
    /// The PRF output (hex, 32 bytes).
    secret: String,
    /// This device's id in the group, once enrolled; None for a visitor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// What other key holders see this device as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Protocols devices that pair through the key may open here (None: all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
    /// Unix seconds.
    #[serde(default)]
    pub enrolled_at: u64,
    /// Which app this device runs for the group, when it isn't the hp2p daemon (e.g.
    /// `"remote-browser"`). Sealed with the name, so only key holders see it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
}

impl std::fmt::Debug for KeyIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyIdentity")
            .field("worker", &self.worker)
            .field("rp_id", &self.rp_id)
            .field("group", &self.group())
            .field("device", &self.device)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A device in the group, as [`devices`] lists it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyDevice {
    pub id: String,
    /// Its name, if it opened with this key (None if sealed under something else).
    pub name: Option<String>,
    /// The app it enrolled for; None for the hp2p daemon (see [`KeyIdentity::app`]).
    #[serde(default)]
    pub app: Option<String>,
    /// Whether its lobby is open now, so a knock can pair with it.
    pub online: bool,
    /// Unix seconds it was last online.
    pub seen: u64,
}

impl KeyIdentity {
    /// From the 32 bytes the key's PRF gave (WebAuthn `prf.results.first`, or CTAP
    /// `hmac-secret` with [`ctap_salt`]).
    pub fn from_prf(worker: &str, rp_id: &str, prf: &[u8]) -> Result<Self> {
        if prf.len() != 32 {
            bail!("the security key gave {} bytes, not 32", prf.len());
        }
        if prf.iter().all(|b| *b == 0) {
            bail!("the security key gave no secret");
        }
        Ok(Self {
            worker: worker.trim_end_matches('/').to_string(),
            rp_id: rp_id.to_string(),
            secret: hex::encode(prf),
            device: None,
            name: None,
            grants: None,
            enrolled_at: 0,
            app: None,
        })
    }

    fn expand(&self, info: &str) -> [u8; 32] {
        let s = hex::decode(&self.secret).unwrap_or_default();
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &s);
        let mut out = [0u8; 32];
        hk.expand(info.as_bytes(), &mut out).expect("32 bytes is a valid HKDF length");
        out
    }

    /// The bearer token the Worker checks (hex).
    pub fn token(&self) -> String {
        hex::encode(self.expand("token"))
    }

    /// The group's public id on the Worker: the first 16 bytes of SHA-256(token), in hex.
    pub fn group(&self) -> String {
        hex::encode(&Sha256::digest(self.expand("token"))[..16])
    }

    /// The SPAKE2 password for pairing with device `dev`. Bound to the group and the
    /// device, so a knock the Worker sends to another device fails closed.
    fn password(&self, dev: &str) -> String {
        format!("hp2p-key:{}:{dev}:{}", self.group(), hex::encode(self.expand("pair")))
    }

    /// A device name (and its app, if any) sealed for the Worker to keep:
    /// base64url(nonce || ciphertext).
    pub fn seal_name(&self, name: &str) -> String {
        use rand::RngCore;
        let name: String = name.chars().take(MAX_NAME).filter(|c| *c != APP_SEP).collect();
        let name = match &self.app {
            Some(app) => format!("{app}{APP_SEP}{name}"),
            None => name,
        };
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let c = ChaCha20Poly1305::new(&self.expand("names").into());
        let ct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: name.as_bytes(), aad: NAME_AAD }).expect("encrypt");
        let mut out = nonce.to_vec();
        out.extend(ct);
        data_encoding::BASE64URL_NOPAD.encode(&out)
    }

    /// A name sealed by [`Self::seal_name`], split into the name and its app; None if it
    /// doesn't open with this key.
    pub fn open_name_app(&self, sealed: &str) -> Option<(String, Option<String>)> {
        let n = self.open_name(sealed)?;
        Some(match n.split_once(APP_SEP) {
            Some((app, name)) => (name.to_string(), Some(app.to_string())),
            None => (n, None),
        })
    }

    /// A name sealed by [`Self::seal_name`], as sealed (with the app prefix, if any).
    pub fn open_name(&self, sealed: &str) -> Option<String> {
        let b = data_encoding::BASE64URL_NOPAD.decode(sealed.as_bytes()).ok()?;
        if b.len() < 12 + 16 {
            return None;
        }
        let c = ChaCha20Poly1305::new(&self.expand("names").into());
        let pt = c.decrypt(Nonce::from_slice(&b[..12]), Payload { msg: &b[12..], aad: NAME_AAD }).ok()?;
        String::from_utf8(pt).ok()
    }

    /// Become a device of the group: get an id, so others can find this one. Keep the
    /// result (it holds the secret) and keep [`lobby`] open.
    pub fn enroll(&mut self, name: &str, grants: Option<Vec<String>>) {
        if self.device.is_none() {
            self.device = Some(random_id());
        }
        self.name = Some(name.chars().take(MAX_NAME).collect());
        self.grants = grants;
        self.enrolled_at = now_secs();
    }

    fn opts(&self, base: &Options) -> Options {
        let mut o = base.clone();
        o.worker = self.worker.clone();
        o
    }

    fn url(&self, o: &Options, action: &str) -> String {
        format!("{}/key/{}/{action}?token={}", o.base(), self.group(), self.token())
    }
}

/// The relying party id the Worker's page uses for security keys, so the CLI asks the key
/// for the same credential. Falls back to the Worker's host name.
pub async fn rp_id(opts: &Options) -> Result<String> {
    crate::session::use_proxy(opts);
    let host = url::Url::parse(&opts.base())?.host_str().unwrap_or_default().to_string();
    match platform::http_get_json(&format!("{}/key/config", opts.base())).await {
        Ok(v) => Ok(v["rp_id"].as_str().filter(|s| !s.is_empty()).map(String::from).unwrap_or(host)),
        Err(e) if format!("{e:#}").contains(": 404") => Ok(host),
        Err(e) => Err(e),
    }
}

fn friendly(e: anyhow::Error) -> anyhow::Error {
    let s = format!("{e:#}");
    if s.contains(": 403") {
        anyhow!("the Worker refused this key's group token")
    } else if s.contains(": 404") {
        anyhow!("this Worker doesn't know security keys yet, or that device has left the group")
    } else if s.contains(": 409") {
        anyhow!("that device isn't online right now; it pairs as soon as it is")
    } else {
        e
    }
}

/// The devices enrolled with this key, newest first.
pub async fn devices(opts: &Options, id: &KeyIdentity) -> Result<Vec<KeyDevice>> {
    let o = id.opts(opts);
    crate::session::use_proxy(&o);
    let v = platform::http_get_json(&id.url(&o, "devices")).await.map_err(friendly)?;
    let mut out: Vec<KeyDevice> = v
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|d| {
            let opened = d["name"].as_str().and_then(|n| id.open_name_app(n));
            Some(KeyDevice {
                id: d["id"].as_str()?.to_string(),
                app: opened.as_ref().and_then(|o| o.1.clone()),
                name: opened.map(|o| o.0),
                online: d["online"].as_bool().unwrap_or(false),
                seen: d["seen"].as_u64().unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| b.online.cmp(&a.online).then(b.seen.cmp(&a.seen)));
    Ok(out)
}

/// Pair with the group's device `dev`: knock on its lobby, then run SPAKE2 with its
/// password. `temp` tells it this device won't keep the pairing (a visit).
pub async fn connect(opts: Options, id: &KeyIdentity, dev: &str, temp: bool) -> Result<Session> {
    let stage = crate::errors::Stage("pairing");
    let o = id.opts(&opts);
    crate::session::use_proxy(&o);
    if id.device.as_deref() == Some(dev) {
        bail!("that's this device");
    }
    let body = serde_json::json!({ "dev": dev, "from": id.device, "temp": temp });
    let v = platform::http_post_json(&id.url(&o, "knock"), &body).await.map_err(friendly).context(stage)?;
    let nameplate = v["nameplate"].as_u64().ok_or_else(|| anyhow!("no mailbox")).context(stage)? as u32;
    let mut s = Box::pin(pair_on(o, nameplate, &id.password(dev), false)).await?;
    s.set_key_device(Some(dev.to_string()));
    if id.device.is_some() {
        s.set_grants(id.grants.clone());
    } else {
        // A visitor offers nothing of its own to the devices it reaches.
        s.set_grants(Some(Vec::new()));
    }
    Ok(s)
}

/// An enrolled device's lobby: knocks from other key holders arrive here. Errors if
/// this device hasn't enrolled.
pub fn lobby(opts: &Options, id: &KeyIdentity) -> Result<Lobby> {
    let dev = id.device.as_deref().ok_or_else(|| anyhow!("this device hasn't enrolled with the key"))?;
    let name = id.seal_name(id.name.as_deref().unwrap_or("device"));
    Ok(Lobby::at(id.opts(opts), format!("key/{}", id.group()), format!("token={}&dev={dev}&name={name}", id.token())))
}

/// The enrolled side of one knock: pair through the mailbox the Worker gave both sides.
pub async fn answer(opts: &Options, id: &KeyIdentity, knock: &Knock) -> Result<Session> {
    let dev = id.device.as_deref().ok_or_else(|| anyhow!("this device hasn't enrolled with the key"))?;
    let mut s = Box::pin(pair_on(id.opts(opts), knock.nameplate, &id.password(dev), true)).await?;
    s.set_grants(id.grants.clone());
    s.set_key_device(Some(knock.from.clone().filter(|f| f.len() <= 32).unwrap_or_else(|| VISITOR.to_string())));
    Ok(s)
}

/// Take device `dev` off the group's list (this one, when it leaves).
pub async fn forget(opts: &Options, id: &KeyIdentity, dev: &str) -> Result<()> {
    let o = id.opts(opts);
    crate::session::use_proxy(&o);
    platform::http_post_json(&id.url(&o, "forget"), &serde_json::json!({ "dev": dev })).await.map(|_| ()).map_err(friendly)
}

/// Talking to a security key from an installed app, through libfido2's command line tools
/// (`fido2-token`, `fido2-cred`, `fido2-assert`: the `fido2-tools` package on Debian and
/// Ubuntu, `libfido2` in Homebrew). They ask for the PIN on the terminal themselves.
#[cfg(not(target_family = "wasm"))]
pub mod fido2 {
    use std::{io::Write, process::Stdio};

    use anyhow::{Context, Result, anyhow, bail};
    use data_encoding::BASE64;

    use super::{USER_ID, USER_NAME, ctap_salt};

    fn tool(name: &str) -> std::process::Command {
        std::process::Command::new(name)
    }

    fn missing(e: std::io::Error, name: &str) -> anyhow::Error {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow!(
                "{name} isn't installed: install libfido2's tools (`sudo apt install fido2-tools`, `brew install libfido2`) and try again"
            )
        } else {
            anyhow!("running {name}: {e}")
        }
    }

    /// The first security key plugged in (`HP2P_FIDO2_DEVICE` picks another).
    pub fn device() -> Result<String> {
        if let Ok(d) = std::env::var("HP2P_FIDO2_DEVICE")
            && !d.is_empty()
        {
            return Ok(d);
        }
        let out = tool("fido2-token").arg("-L").output().map_err(|e| missing(e, "fido2-token"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        parse_device_list(&text).ok_or_else(|| anyhow!("no security key found: plug it in and try again"))
    }

    pub(crate) fn parse_device_list(text: &str) -> Option<String> {
        text.lines().find_map(|l| {
            // "/dev/hidraw3: vendor=0x1050, product=0x0407 (Yubico YubiKey ...)", or on a
            // Mac "ioreg://4294970087: ...".
            let (path, _) = l.split_once(": ")?;
            let path = path.trim();
            (!path.is_empty()).then(|| path.to_string())
        })
    }

    fn run(name: &str, args: &[&str], input: &str) -> Result<String> {
        let mut child = tool(name)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| missing(e, name))?;
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let err = err.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
            if err.contains("FIDO_ERR_NO_CREDENTIALS") {
                bail!("this security key has no hp2p credential yet: set it up first (`hp2p key setup`, or Set up a key on the page)");
            }
            if err.contains("FIDO_ERR_PIN_INVALID") {
                bail!("wrong PIN");
            }
            if err.contains("FIDO_ERR_PIN_NOT_SET") || err.contains("FIDO_ERR_UNSUPPORTED_OPTION") {
                bail!("this security key needs a PIN: set one (`fido2-token -S DEVICE`, or Yubico Authenticator) and try again");
            }
            bail!("{name} failed: {}", if err.is_empty() { format!("exit {}", out.status) } else { err });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn challenge() -> String {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        BASE64.encode(&b)
    }

    /// The key's PRF output for hp2p's credential under `rp_id` (asks for the PIN and a
    /// touch). The same 32 bytes a browser gets from WebAuthn's `prf` on that credential.
    pub fn derive(rp_id: &str) -> Result<[u8; 32]> {
        let dev = device()?;
        let input = format!("{}\n{rp_id}\n{}\n", challenge(), BASE64.encode(&ctap_salt()));
        // -r: the discoverable credential, -h: hmac-secret, -v: PIN (user verification).
        // User verification has to be on everywhere: a key gives a different secret
        // without it.
        let out = run("fido2-assert", &["-G", "-r", "-h", "-v", &dev], &input).context("asking the security key")?;
        pick_secret(&out)
    }

    /// From `fido2-assert -G -r -h` output: blocks of six lines (client data hash, rp id,
    /// authenticator data, signature, user id, hmac secret), one per credential. Takes the
    /// one whose user id is hp2p's.
    pub(crate) fn pick_secret(out: &str) -> Result<[u8; 32]> {
        let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        let mut found = Vec::new();
        for b in lines.chunks(6) {
            let [_, _, _, _, user, hmac] = b else { continue };
            let user = BASE64.decode(user.as_bytes()).unwrap_or_default();
            let hmac = BASE64.decode(hmac.as_bytes()).unwrap_or_default();
            if user == USER_ID {
                found.push(hmac);
            }
        }
        match found.as_slice() {
            [one] => one.as_slice().try_into().map_err(|_| anyhow!("the security key gave a secret of the wrong length")),
            [] => bail!("this security key has no hp2p credential for this site yet: set it up first (`hp2p key setup`)"),
            _ => bail!("this security key has more than one hp2p credential for this site"),
        }
    }

    /// Whether the key already has hp2p's credential for `rp_id` (asks for the PIN).
    pub fn has_credential(rp_id: &str) -> Result<bool> {
        match derive(rp_id) {
            Ok(_) => Ok(true),
            Err(e) if format!("{e:#}").contains("no hp2p credential") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Make hp2p's discoverable credential for `rp_id`, with `hmac-secret` (asks for the PIN
    /// and a touch). It replaces one made before, and with it the secret: check first.
    pub fn create(rp_id: &str) -> Result<()> {
        let dev = device()?;
        let input = format!("{}\n{rp_id}\n{USER_NAME}\n{}\n", challenge(), BASE64.encode(USER_ID));
        run("fido2-cred", &["-M", "-r", "-h", "-v", &dev, "es256"], &input).context("making the credential")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> KeyIdentity {
        KeyIdentity::from_prf("https://w.example/", "example.com", &[b; 32]).unwrap()
    }

    #[test]
    fn ctap_salt_matches_webauthn() {
        // SHA-256("WebAuthn PRF" || 0x00 || "hp2p identity v1"), as browsers compute it.
        let mut h = Sha256::new();
        h.update([b"WebAuthn PRF".as_slice(), &[0], PRF_INPUT.as_bytes()].concat());
        assert_eq!(ctap_salt(), <[u8; 32]>::from(h.finalize()));
    }

    #[test]
    fn derivations_are_stable_and_separate() {
        let a = id(1);
        assert_eq!(a.worker, "https://w.example");
        assert_eq!(a.group().len(), 32);
        assert_eq!(a.token().len(), 64);
        assert_eq!(a.group(), hex::encode(&Sha256::digest(hex::decode(a.token()).unwrap())[..16]));
        assert_eq!(a.group(), id(1).group());
        assert_ne!(a.group(), id(2).group());
        assert_ne!(a.password("aa"), a.password("bb"));
        assert!(!a.password("aa").contains(&a.token()));
        assert!(KeyIdentity::from_prf("w", "r", &[0; 32]).is_err());
        assert!(KeyIdentity::from_prf("w", "r", &[1; 16]).is_err());
    }

    #[test]
    fn names_open_only_with_the_same_key() {
        let a = id(1);
        let s = a.seal_name("laptop");
        assert_eq!(a.open_name(&s).as_deref(), Some("laptop"));
        assert_eq!(id(2).open_name(&s), None);
        assert_eq!(a.open_name("garbage"), None);
        let mut rb = id(1);
        rb.app = Some("remote-browser".into());
        let s = rb.seal_name("desk");
        assert_eq!(a.open_name_app(&s), Some(("desk".into(), Some("remote-browser".into()))));
        assert_eq!(a.open_name_app(&a.seal_name("laptop")), Some(("laptop".into(), None)));
    }

    #[test]
    fn debug_hides_the_secret() {
        let a = id(7);
        let d = format!("{a:?}");
        assert!(!d.contains(&a.secret) && !d.contains(&a.token()), "{d}");
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn fido2_output() {
        use data_encoding::BASE64;
        assert_eq!(
            fido2::parse_device_list("/dev/hidraw3: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)\n").as_deref(),
            Some("/dev/hidraw3")
        );
        assert_eq!(fido2::parse_device_list(""), None);
        let block = |user: &[u8], h: u8| format!("cdh\nexample.com\nauth\nsig\n{}\n{}\n", BASE64.encode(user), BASE64.encode(&[h; 32]));
        let out = format!("{}{}", block(b"someone-else", 1), block(USER_ID, 2));
        assert_eq!(fido2::pick_secret(&out).unwrap(), [2; 32]);
        assert!(fido2::pick_secret(&block(b"x", 1)).is_err());
    }

    /// Needs a running Worker (`HP2P_TEST_WORKER`, as in `node::tests`). Skipped without.
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn key_holders_pair_with_an_enrolled_device() {
        let Ok(worker) = std::env::var("HP2P_TEST_WORKER") else {
            eprintln!("skipped: set HP2P_TEST_WORKER to a running Worker");
            return;
        };
        let mut opts = Options::new(worker.clone());
        opts.webrtc = false;
        let secret: [u8; 32] = rand::random();
        let mut home = KeyIdentity::from_prf(&worker, "localhost", &secret).unwrap();
        home.enroll("home server", None);
        let mut lobby = lobby(&opts, &home).unwrap();
        let (o2, h2) = (opts.clone(), home.clone());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let host = tokio::spawn(async move {
            while let Ok(k) = lobby.next().await {
                let (o3, h3, tx) = (o2.clone(), h2.clone(), tx.clone());
                tokio::spawn(async move {
                    let r = Box::pin(answer(&o3, &h3, &k)).await;
                    let _ = tx.send(r.map(|s| (s.pair_record(), k.temp)));
                });
            }
        });
        // The lobby is listed once it's open.
        let visitor = KeyIdentity::from_prf(&worker, "localhost", &secret).unwrap();
        let mut list = Vec::new();
        for _ in 0..50 {
            list = devices(&opts, &visitor).await.unwrap();
            if list.iter().any(|d| d.online) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0].name.as_deref(), Some("home server"));
        let dev = list[0].id.clone();

        // A visitor pairs, and the enrolled side marks it as one.
        let s = Box::pin(connect(opts.clone(), &visitor, &dev, true)).await.unwrap();
        assert_eq!(s.pair_record().key_device.as_deref(), Some(dev.as_str()));
        let (rec, temp) = rx.recv().await.unwrap().unwrap();
        assert!(temp);
        assert_eq!(rec.key_device.as_deref(), Some(VISITOR));
        assert_eq!(rec.peer, s.endpoint.id().to_string());

        // Another key: the Worker refuses its token for this group, and even a knock that
        // got through couldn't pair, since the password differs.
        let other = KeyIdentity::from_prf(&worker, "localhost", &[9u8; 32]).unwrap();
        assert!(devices(&opts, &other).await.unwrap().is_empty());
        let mut forged = other.clone();
        forged.secret = hex::encode([8u8; 32]);
        assert!(Box::pin(connect(opts.clone(), &forged, &dev, true)).await.is_err());

        // Leaving takes it off the list.
        host.abort();
        forget(&opts, &home, &dev).await.unwrap();
        assert!(devices(&opts, &visitor).await.unwrap().iter().all(|d| d.id != dev));
    }
}

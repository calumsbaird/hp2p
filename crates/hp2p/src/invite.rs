//! Invites: a device lets others pair with it, for a while and a number of times, without
//! anyone being at both devices at once.
//!
//! The inviting device asks the Worker for an invite id and keeps a "lobby" connection to
//! it open (a hibernating WebSocket, or HTTPS polling). The invite is shared as a code to
//! write down or send (`4821-maple-otter-tiger-pearl-snow-river`: the id, then six secret
//! words) or as a link with a 128-bit secret in its `#` fragment, which never reaches a
//! server. A device that redeems it "knocks": the Worker hands both sides a fresh pairing
//! mailbox, and they run the same SPAKE2 pairing as a short code, with the invite's secret
//! as the password. So the Worker learns nothing it could pair with, a wrong guess fails
//! closed, and each guess costs a full pairing run. Only a wrong secret counts as a guess (a
//! knock that never shows up doesn't); after [`FREE_FAILURES`] of them the inviting device
//! answers less and less often, up to once every [`MAX_LOCKOUT`], instead of withdrawing
//! the invite, so guessing can't be used to take it away.
//!
//! `hp2p pair` (show a code now) is an invite too: one use, ten minutes, four words.
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};

use crate::{
    Options, Session,
    pairing::{self, Code, MailboxSocket},
    platform,
    session::{IS_BROWSER, open_mailbox, timeout},
};

/// Wrong guesses an invite takes before the inviting device starts to slow down.
pub const FREE_FAILURES: u32 = 3;
/// After [`FREE_FAILURES`], the wait before the next knock is answered: this, doubling
/// with each further wrong guess, up to [`MAX_LOCKOUT`].
pub const FIRST_LOCKOUT: Duration = Duration::from_secs(30);
pub const MAX_LOCKOUT: Duration = Duration::from_secs(3600);
/// Longest an invite may last.
pub const MAX_TTL: Duration = Duration::from_secs(30 * 86400);
/// How long one pairing run through a mailbox may take, once a knock is in.
const PAIR_WAIT: Duration = Duration::from_secs(60);
/// How often an idle lobby WebSocket says it's alive. The Worker answers without waking up.
const LOBBY_PING: Duration = Duration::from_secs(50);

/// What a new invite allows.
#[derive(Debug, Clone)]
pub struct InviteSpec {
    /// How many devices may pair with it. 0 means no limit until it expires.
    pub uses: u32,
    pub ttl: Duration,
    /// Secret words in its code (2 to 8).
    pub words: usize,
}

impl InviteSpec {
    /// `hp2p pair`: one device, ten minutes, four words.
    pub fn pair_now() -> Self {
        Self { uses: 1, ttl: Duration::from_secs(600), words: pairing::PAIR_WORDS }
    }
}

impl Default for InviteSpec {
    fn default() -> Self {
        Self { uses: 1, ttl: Duration::from_secs(86400), words: pairing::INVITE_WORDS }
    }
}

/// An invite as the inviting device keeps it. It holds the secrets: store it like a key.
#[derive(Clone, Serialize, Deserialize)]
pub struct Invite {
    /// Worker base URL.
    pub worker: String,
    /// Public: picks the lobby on the Worker. The first part of the code and the link.
    pub id: u32,
    /// The secret words of the code.
    pub words: Vec<String>,
    /// The link's secret (base64url, 128 bits).
    pub link_secret: String,
    /// Proves to the Worker that this device made the invite (lobby and revoke).
    pub token: String,
    /// Unix seconds.
    pub created_at: u64,
    pub expires_at: u64,
    /// Pairings still allowed; None means no limit.
    pub uses_left: Option<u32>,
    /// Pairings made with it so far.
    pub used: u32,
    /// Wrong guesses so far (the words or the link didn't match).
    pub failures: u32,
    /// Unix seconds of the last wrong guess.
    #[serde(default)]
    pub last_failure: u64,
    /// Pairing runs going now. Each could be a wrong guess, so they count towards the lockout.
    #[serde(skip)]
    pub inflight: u32,
    /// What the app calls devices paired through it, if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Protocols devices paired through it may open here; None means all (see
    /// [`crate::PairRecord::grants`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
    /// The device group that devices paired through it join here, if not the default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("id", &self.id)
            .field("expires_at", &self.expires_at)
            .field("uses_left", &self.uses_left)
            .field("used", &self.used)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

fn now_secs() -> u64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A random base64url secret of `n` bytes.
fn random_secret(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    data_encoding::BASE64URL_NOPAD.encode(&b)
}

/// How the device that knocks proves it has the invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Words,
    Link,
}

/// The SPAKE2 password for one kind of secret. The invite's id is in it, so a secret only
/// ever works with the invite it was made for.
fn password(id: u32, kind: Kind, secret: &str) -> String {
    match kind {
        Kind::Words => format!("hp2p-invite:{id}:words:{secret}"),
        Kind::Link => format!("hp2p-invite:{id}:link:{secret}"),
    }
}

impl Invite {
    /// The code to write down or read out: the id, then the secret words.
    pub fn code(&self) -> String {
        format!("{}-{}", self.id, self.words.join("-"))
    }
    /// The link's `#` fragment, without the `#`: `i=<id>.<secret>`.
    pub fn fragment(&self) -> String {
        format!("i={}.{}", self.id, self.link_secret)
    }
    /// A link to the Worker's page that pairs a browser (or, pasted, the app).
    pub fn link(&self) -> String {
        format!("{}/#{}", self.worker.trim_end_matches('/'), self.fragment())
    }
    pub fn expired(&self) -> bool {
        now_secs() >= self.expires_at
    }
    /// Whether it can still pair anyone.
    pub fn live(&self) -> bool {
        !self.expired() && self.uses_left != Some(0)
    }
    /// How long after the last wrong guess the next knock waits, given `failures` of them.
    pub fn lockout(failures: u32) -> Duration {
        if failures < FREE_FAILURES {
            return Duration::ZERO;
        }
        let n = (failures - FREE_FAILURES).min(16);
        FIRST_LOCKOUT.saturating_mul(1 << n).min(MAX_LOCKOUT)
    }
    /// Whether a knock arriving now should be ignored: too many wrong guesses lately.
    pub fn locked(&self) -> bool {
        now_secs() < self.last_failure + Self::lockout(self.failures).as_secs()
    }
    /// Whether to answer a knock now, counting runs already going as possible wrong guesses:
    /// past [`FREE_FAILURES`] only one runs at a time, and only once the lockout is over.
    pub fn may_answer(&self) -> bool {
        self.live() && (self.failures + self.inflight < FREE_FAILURES || (self.inflight == 0 && !self.locked()))
    }
    /// Note how a pairing run ended. Returns whether it was a wrong guess.
    pub fn record(&mut self, r: &Result<Session>) -> bool {
        match r {
            Ok(_) => {
                self.used += 1;
                false
            }
            Err(e) if pairing::is_bad_code(e) => {
                self.failures += 1;
                self.last_failure = now_secs();
                true
            }
            Err(_) => false,
        }
    }
    fn opts(&self, base: &Options) -> Options {
        let mut o = base.clone();
        o.worker = self.worker.clone();
        o
    }
}

/// Ask the Worker for a new invite.
pub async fn create(opts: &Options, spec: &InviteSpec) -> Result<Invite> {
    if !(pairing::MIN_WORDS..=pairing::MAX_WORDS).contains(&spec.words) {
        bail!("an invite has {} to {} words", pairing::MIN_WORDS, pairing::MAX_WORDS);
    }
    let ttl = spec.ttl.min(MAX_TTL).max(Duration::from_secs(60));
    crate::session::use_proxy(opts);
    let v = platform::http_post_json(&format!("{}/invite/allocate", opts.base()), &serde_json::json!({ "ttl_s": ttl.as_secs() }))
        .await
        .context(crate::errors::Stage("pairing"))?;
    let id: u32 = v["id"].as_str().ok_or_else(|| anyhow!("no invite id"))?.parse()?;
    let token = v["token"].as_str().ok_or_else(|| anyhow!("no invite token"))?.to_string();
    let now = now_secs();
    Ok(Invite {
        worker: opts.base(),
        id,
        words: pairing::random_words(spec.words),
        link_secret: random_secret(16),
        token,
        created_at: now,
        expires_at: v["expires_at"].as_u64().unwrap_or(now + ttl.as_secs()),
        uses_left: if spec.uses == 0 { None } else { Some(spec.uses) },
        used: 0,
        failures: 0,
        last_failure: 0,
        inflight: 0,
        name: None,
        grants: None,
        group: None,
    })
}

/// Withdraw an invite on the Worker, so nobody can knock on it any more.
pub async fn revoke(opts: &Options, inv: &Invite) -> Result<()> {
    let o = inv.opts(opts);
    crate::session::use_proxy(&o);
    platform::http_post_json(&format!("{}/invite/{}/revoke?token={}", o.base(), inv.id, inv.token), &serde_json::json!({}))
        .await
        .map(|_| ())
}

/// A redemption on its way: the knocking device's mailbox and which secret it used.
#[derive(Debug, Clone, Deserialize)]
pub struct Knock {
    pub nameplate: u32,
    #[serde(default)]
    pub kind: Kind,
    /// Security key lobbies ([`crate::key`]): the knocking device's id in the key's group,
    /// if it is enrolled there itself.
    #[serde(default)]
    pub from: Option<String>,
    /// Security key lobbies: the knocking device won't keep the pairing (a browser that
    /// touched the key for one visit), so this side needn't either.
    #[serde(default)]
    pub temp: bool,
}

/// The inviting device's connection to its invite's lobby on the Worker. It reconnects by
/// itself, WebSocket first, then HTTPS polling. A device enrolled with a security key keeps
/// one of these too ([`crate::key`]).
pub struct Lobby {
    opts: Options,
    /// `invite/<id>` or `key/<group>`.
    path: String,
    /// The query that proves the right to it: `token=...` and, for a key, the device.
    query: String,
    ws: Option<pairing::AnyMailbox>,
    queue: std::collections::VecDeque<Knock>,
    polling: bool,
}

impl Lobby {
    pub fn new(opts: &Options, inv: &Invite) -> Self {
        Self::at(inv.opts(opts), format!("invite/{}", inv.id), format!("token={}", inv.token))
    }

    pub(crate) fn at(opts: Options, path: String, query: String) -> Self {
        Self { opts, path, query, ws: None, queue: Default::default(), polling: false }
    }

    async fn connect(&mut self) -> Result<()> {
        crate::session::use_proxy(&self.opts);
        if !self.polling {
            let url = format!("{}/{}/host?{}", self.opts.ws_base(), self.path, self.query);
            match timeout(self.opts.websocket_timeout, platform::mailbox_connect(&url)).await {
                Some(Ok(m)) => {
                    self.ws = Some(pairing::AnyMailbox::WebSocket(m));
                    return Ok(());
                }
                Some(Err(e)) => tracing::info!("invite lobby WebSocket failed, polling instead: {e:#}"),
                None => tracing::info!("invite lobby WebSocket timed out, polling instead"),
            }
            self.polling = true;
        }
        Ok(())
    }

    /// Wait for the next knock. Errors only when the invite is gone from the Worker
    /// (expired or revoked); a dropped connection is retried with backoff.
    pub async fn next(&mut self) -> Result<Knock> {
        let mut backoff = Duration::from_secs(1);
        loop {
            if let Some(k) = self.queue.pop_front() {
                return Ok(k);
            }
            if self.polling {
                let url = format!("{}/{}/wait?{}&wait=25000", self.opts.base(), self.path, self.query);
                match platform::http_get_json(&url).await {
                    Ok(v) => {
                        backoff = Duration::from_secs(1);
                        for k in v.as_array().cloned().unwrap_or_default() {
                            if let Ok(k) = serde_json::from_value::<Knock>(k) {
                                self.queue.push_back(k);
                            }
                        }
                    }
                    Err(e) if gone(&e) => return Err(e.context("the invite has expired or was withdrawn")),
                    Err(e) => {
                        tracing::info!("invite lobby: {e:#}");
                        platform::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(60));
                    }
                }
                continue;
            }
            if self.ws.is_none() {
                if let Err(e) = self.connect().await {
                    tracing::info!("invite lobby: {e:#}");
                }
                if self.ws.is_none() && !self.polling {
                    platform::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
                continue;
            }
            let ws = self.ws.as_mut().unwrap();
            match timeout(LOBBY_PING, ws.recv()).await {
                None => {
                    if ws.send(r#"{"type":"ping"}"#.into()).await.is_err() {
                        self.ws = None;
                    }
                }
                Some(Ok(t)) => {
                    backoff = Duration::from_secs(1);
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
                    match v["type"].as_str() {
                        Some("knock") => {
                            if let Ok(k) = serde_json::from_value::<Knock>(v) {
                                self.queue.push_back(k);
                            }
                        }
                        Some("gone") => bail!("the invite has expired or was withdrawn"),
                        _ => {}
                    }
                }
                Some(Err(e)) => {
                    tracing::info!("invite lobby closed: {e:#}");
                    self.ws = None;
                    // A lobby that won't reopen may be gone: ask over HTTPS, which says so.
                    let url = format!("{}/{}/wait?{}&wait=0", self.opts.base(), self.path, self.query);
                    if let Err(e) = platform::http_get_json(&url).await
                        && gone(&e)
                    {
                        return Err(e.context("the invite has expired or was withdrawn"));
                    }
                    platform::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
        }
    }
}

fn gone(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}");
    s.contains(": 404") || s.contains(": 410")
}

/// The inviting side of one knock: pair through the mailbox the Worker gave both sides.
/// Uses a fresh key, as every pairing does.
pub async fn answer(opts: &Options, inv: &Invite, knock: &Knock) -> Result<Session> {
    let o = inv.opts(opts);
    let secret = match knock.kind {
        Kind::Words => inv.words.join("-"),
        Kind::Link => inv.link_secret.clone(),
    };
    let pw = password(inv.id, knock.kind, &secret);
    let mut s = Box::pin(pair_on(o, knock.nameplate, &pw, true)).await?;
    s.set_grants(inv.grants.clone());
    Ok(s)
}

/// Run SPAKE2 with `pw` through the pairing mailbox `nameplate`, then start the session.
/// Uses a fresh key, as every pairing does.
pub(crate) async fn pair_on(opts: Options, nameplate: u32, pw: &str, host: bool) -> Result<Session> {
    let stage = crate::errors::Stage("pairing");
    let sk = opts.secret_key.clone().unwrap_or_else(SecretKey::generate);
    let mut mb = open_mailbox(&opts, &format!("pair/{nameplate}")).await.context(stage)?;
    let paired = timeout(PAIR_WAIT, pairing::run(&mut mb, pw, host, sk.public(), IS_BROWSER))
        .await
        .ok_or_else(|| {
            if host { anyhow!("the other device left before pairing finished") } else { anyhow!("the other device didn't answer") }
        })
        .context(stage)?
        .context(stage)?;
    drop(mb);
    Box::pin(Session::establish(opts, sk, paired)).await.context(crate::errors::Stage("relay"))
}

/// What a device was given to pair with: a code it typed, or a link (or its fragment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ticket {
    Code(Code),
    Link { id: u32, secret: String },
}

impl Ticket {
    pub fn parse(s: &str) -> Result<Ticket> {
        let s = s.trim();
        // A whole link, or just its fragment.
        let frag = s.rsplit_once('#').map(|(_, f)| f).unwrap_or(s);
        let frag = frag.trim_start_matches('#');
        if let Some(rest) = frag.strip_prefix("i=") {
            let (id, secret) = rest.split_once('.').ok_or_else(|| anyhow!("this invite link is cut short"))?;
            let id = id.parse().context("this invite link is damaged")?;
            if data_encoding::BASE64URL_NOPAD.decode(secret.as_bytes()).map(|b| b.len()).unwrap_or(0) < 16 {
                bail!("this invite link is cut short");
            }
            return Ok(Ticket::Link { id, secret: secret.to_string() });
        }
        Ok(Ticket::Code(Code::parse(&frag.replace("%20", " "))?))
    }
}

/// The joining side: knock on an invite (or a code shown with `hp2p pair`) and pair.
pub async fn redeem(opts: Options, ticket: &Ticket) -> Result<Session> {
    let stage = crate::errors::Stage("pairing");
    let (id, kind, secret) = match ticket {
        Ticket::Code(c) => (c.nameplate, Kind::Words, c.secret()),
        Ticket::Link { id, secret } => (*id, Kind::Link, secret.clone()),
    };
    crate::session::use_proxy(&opts);
    let v = platform::http_post_json(&format!("{}/invite/{id}/knock", opts.base()), &serde_json::json!({ "kind": kind }))
        .await
        .map_err(|e| {
            let s = format!("{e:#}");
            if s.contains(": 404") {
                anyhow!("no such code or invite, or it has expired")
            } else if s.contains(": 409") {
                anyhow!("the device that made this code or invite isn't online right now; try again when it is")
            } else {
                e
            }
        })
        .context(stage)?;
    let nameplate = v["nameplate"]
        .as_u64()
        .or_else(|| v["nameplate"].as_str().and_then(|s| s.parse().ok()))
        .ok_or_else(|| anyhow!("no mailbox"))
        .context(stage)?;
    let pw = password(id, kind, &secret);
    Box::pin(pair_on(opts, nameplate as u32, &pw, false)).await.map_err(|e| {
        if format!("{e:#}").contains("didn't answer") {
            anyhow!("the device that made this code or invite didn't answer (after a few wrong codes it waits a while before it answers again; try again in a minute)")
                .context(stage)
        } else {
            e
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a running Worker (`HP2P_TEST_WORKER`, as in `node::tests`). Skipped without.
    #[cfg(not(target_family = "wasm"))]
    #[tokio::test]
    async fn invite_pairs_twice_by_code_and_link_then_stops() {
        let Ok(worker) = std::env::var("HP2P_TEST_WORKER") else {
            eprintln!("skipped: set HP2P_TEST_WORKER to a running Worker");
            return;
        };
        let mut opts = Options::new(worker);
        opts.webrtc = false;
        let mut inv = create(&opts, &InviteSpec { uses: 2, ttl: Duration::from_secs(600), words: 6 }).await.unwrap();
        assert_eq!(inv.words.len(), 6);
        let mut lobby = Lobby::new(&opts, &inv);
        // The inviting side answers knocks as they come, as the daemon does.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (o2, inv2) = (opts.clone(), inv.clone());
        let host = tokio::spawn(async move {
            loop {
                let k = lobby.next().await;
                let Ok(k) = k else { return };
                let (o3, inv3, tx) = (o2.clone(), inv2.clone(), tx.clone());
                tokio::spawn(async move {
                    let r = Box::pin(answer(&o3, &inv3, &k)).await.map(|_| ());
                    let _ = tx.send(r);
                });
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;

        // Wrong words: fails on both sides, closed.
        let mut bad = inv.words.clone();
        bad[0] = if bad[0] == "acid" { "acorn".into() } else { "acid".into() };
        let wrong = Ticket::parse(&format!("{}-{}", inv.id, bad.join("-"))).unwrap();
        assert!(Box::pin(redeem(opts.clone(), &wrong)).await.is_err());
        assert!(rx.recv().await.unwrap().is_err());

        // By code, then by link.
        let a = Box::pin(redeem(opts.clone(), &Ticket::parse(&inv.code()).unwrap())).await.unwrap();
        assert!(rx.recv().await.unwrap().is_ok());
        let b = Box::pin(redeem(opts.clone(), &Ticket::parse(&inv.link()).unwrap())).await.unwrap();
        assert!(rx.recv().await.unwrap().is_ok());
        assert_ne!(a.pair_record().room, b.pair_record().room, "each pairing gets its own room");

        // Withdrawn: knocking fails, and the lobby ends.
        inv.uses_left = Some(0);
        revoke(&opts, &inv).await.unwrap();
        let Err(e) = Box::pin(redeem(opts.clone(), &Ticket::parse(&inv.code()).unwrap())).await else { panic!("redeemed a revoked invite") };
        assert!(format!("{e:#}").contains("expired"), "{e:#}");
        tokio::time::timeout(Duration::from_secs(10), host).await.expect("lobby ended").unwrap();
    }

    #[test]
    fn tickets() {
        assert!(Ticket::parse("42-maple-otter").unwrap_err().to_string().contains("older"));
        let t = Ticket::parse("4821-maple-otter-tiger-pearl-snow-river").unwrap();
        assert!(matches!(t, Ticket::Code(ref c) if c.nameplate == 4821 && c.words.len() == 6));
        let secret = data_encoding::BASE64URL_NOPAD.encode(&[7u8; 16]);
        let link = format!("https://hp2p.example.com/#i=99.{secret}");
        assert_eq!(Ticket::parse(&link).unwrap(), Ticket::Link { id: 99, secret: secret.clone() });
        assert_eq!(Ticket::parse(&format!("i=99.{secret}")).unwrap(), Ticket::Link { id: 99, secret });
        assert!(Ticket::parse("https://x/#i=99.abc").is_err());
    }

    #[test]
    fn passwords_are_bound_to_the_invite_and_kind() {
        assert_ne!(password(1, Kind::Words, "a-b"), password(2, Kind::Words, "a-b"));
        assert_ne!(password(1, Kind::Words, "a-b"), password(1, Kind::Link, "a-b"));
    }

    #[test]
    fn debug_hides_secrets() {
        let inv = Invite {
            worker: "w".into(),
            id: 5,
            words: vec!["maple".into()],
            link_secret: "SECRETLINK".into(),
            token: "SECRETTOKEN".into(),
            created_at: 0,
            expires_at: 0,
            uses_left: None,
            used: 0,
            failures: 0,
            last_failure: 0,
            inflight: 0,
            name: None,
            grants: None,
            group: None,
        };
        let d = format!("{inv:?}");
        assert!(!d.contains("maple") && !d.contains("SECRET"), "{d}");
    }

    #[test]
    fn only_wrong_codes_count_and_they_slow_it_down() {
        let mut inv = Invite {
            worker: "w".into(),
            id: 5,
            words: vec![],
            link_secret: String::new(),
            token: String::new(),
            created_at: 0,
            expires_at: u64::MAX,
            uses_left: None,
            used: 0,
            failures: 0,
            last_failure: 0,
            inflight: 0,
            name: None,
            grants: None,
            group: None,
        };
        // A knocker that never showed up isn't a guess.
        assert!(!inv.record(&Err(anyhow!("timed out"))));
        assert_eq!(inv.failures, 0);
        // Runs in flight count: past FREE_FAILURES only one at a time.
        inv.inflight = FREE_FAILURES;
        assert!(!inv.may_answer());
        inv.inflight = 0;
        for _ in 0..FREE_FAILURES {
            assert!(inv.may_answer());
            assert!(inv.record(&Err(anyhow::Error::new(pairing::BadCode).context("pairing"))));
        }
        assert!(inv.locked() && !inv.may_answer() && inv.live(), "locked, not withdrawn");
        inv.last_failure = 0;
        assert!(inv.may_answer());
        inv.inflight = 1;
        assert!(!inv.may_answer());
        assert_eq!(Invite::lockout(FREE_FAILURES), FIRST_LOCKOUT);
        assert_eq!(Invite::lockout(FREE_FAILURES + 1), FIRST_LOCKOUT * 2);
        assert_eq!(Invite::lockout(1000), MAX_LOCKOUT);
    }
}

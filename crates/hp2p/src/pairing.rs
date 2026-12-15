//! Short-code pairing, Magic Wormhole style.
//!
//! A code is a public number (the nameplate, or an invite's id) and secret words:
//! `42-maple-otter-tiger-pearl`. The other side types it in (or opens a link that carries a
//! long secret instead, see [`crate::invite`]). Both join the nameplate's mailbox on the
//! Worker and run SPAKE2 with the whole code as the password, so the Worker (or anyone who
//! sees the nameplate) learns nothing and gets one guess at most. From the shared key both
//! sides derive the room id, and exchange their iroh endpoint ids encrypted, so each side
//! knows exactly which key the other will connect with.
use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};

/// 256 short, distinct English words: one byte each.
pub const WORDS: [&str; 256] = [
    "acid", "acorn", "actor", "adobe", "aisle", "alarm", "album", "alley", "amber", "angle", "ankle", "apple",
    "apron", "arena", "arrow", "aspen", "atlas", "attic", "audio", "badge", "bagel", "baker", "bamboo", "banjo",
    "barn", "basil", "beach", "beard", "bench", "berry", "bison", "blade", "blaze", "bloom", "board", "bonus",
    "boots", "brain", "brass", "bread", "brick", "broom", "brush", "bugle", "cabin", "cable", "cactus", "camel",
    "candle", "canoe", "cargo", "carpet", "cedar", "chalk", "charm", "chess", "chili", "cider", "cinema", "clay",
    "cliff", "clock", "cloud", "clover", "coast", "cobalt", "cocoa", "comet", "coral", "cotton", "cougar", "crane",
    "crayon", "creek", "crown", "cube", "daisy", "dance", "delta", "denim", "desert", "diary", "dingo", "disco",
    "dock", "dolphin", "donut", "dragon", "drum", "dune", "eagle", "easel", "echo", "eclipse", "elbow", "elm",
    "ember", "emerald", "engine", "falcon", "fable", "fancy", "feast", "fern", "ferry", "fiddle", "fig", "flame",
    "flute", "focus", "forest", "fossil", "fox", "frost", "galaxy", "garden", "garlic", "gecko", "gem", "ginger",
    "glacier", "globe", "goose", "grape", "gravel", "guitar", "hammer", "harbor", "harp", "hazel", "helmet",
    "heron", "honey", "hotel", "husky", "igloo", "index", "indigo", "iris", "island", "ivory", "jacket", "jaguar",
    "jasmine", "jelly", "jewel", "juice", "jungle", "kayak", "kettle", "kiwi", "koala", "ladder", "lagoon", "lamp",
    "lantern", "lava", "lemon", "lily", "lime", "linen", "lizard", "llama", "lobster", "lotus", "lunar", "magnet",
    "mango", "maple", "marble", "meadow", "melon", "mint", "mirror", "mocha", "moose", "mosaic", "muffin", "nectar",
    "needle", "nickel", "noodle", "nutmeg", "oasis", "ocean", "olive", "onion", "opal", "orbit", "orchid", "otter",
    "owl", "oyster", "paddle", "panda", "paper", "parrot", "peach", "pearl", "pebble", "pepper", "piano", "pickle",
    "pilot", "pine", "pixel", "planet", "plum", "polar", "pony", "poppy", "prism", "pumpkin", "puzzle", "quartz",
    "quill", "rabbit", "radar", "radish", "raven", "reef", "ribbon", "river", "robin", "rocket", "ruby", "saddle",
    "salmon", "sand", "satin", "scarf", "shell", "silver", "sketch", "sled", "snow", "sofa", "spice", "spruce",
    "squid", "stone", "sugar", "summit", "swan", "tango", "teapot", "thunder", "tiger", "toast", "topaz", "tulip",
    "tundra", "turtle", "umbrella", "willow", "zebra",
];

/// SPAKE2 key confirmation failed: the other side had different words or a different link.
/// The only pairing failure that counts as a guess.
#[derive(Debug, Clone, Copy)]
pub struct BadCode;
impl std::fmt::Display for BadCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pairing failed: the code didn't match")
    }
}
impl std::error::Error for BadCode {}
/// Whether `e` is (or wraps) a [`BadCode`].
pub fn is_bad_code(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<BadCode>())
}

/// Words in a code shown for pairing now: 4 words, 32 bits. An attacker gets one guess per
/// try, and after [`crate::invite::FREE_FAILURES`] wrong ones the device showing the code
/// answers less and less often (see [`crate::Invite::locked`]).
pub const PAIR_WORDS: usize = 4;
/// Words in an invite that lasts longer: 6 words, 48 bits.
pub const INVITE_WORDS: usize = 6;
/// Fewest words a code may have. Two-word codes from builds before invites don't join.
pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 8;

/// A pairing code: the invite's number (`/invite/<id>`), then secret words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub nameplate: u32,
    pub words: Vec<String>,
}

/// `n` random code words, joined by dashes.
pub fn random_words(n: usize) -> Vec<String> {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b.iter().map(|i| WORDS[*i as usize].to_string()).collect()
}

impl Code {
    pub fn random(nameplate: u32, words: usize) -> Self {
        Self { nameplate, words: random_words(words) }
    }
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split(['-', ' ', '.', ',']).filter(|p| !p.is_empty()).collect();
        if parts.len() == 3 {
            bail!("that's a code from an older hp2p; update both devices and make a new one");
        }
        if parts.len() < 1 + MIN_WORDS || parts.len() > 1 + MAX_WORDS {
            bail!("a code looks like 42-maple-otter-tiger-pearl");
        }
        let nameplate = parts[0].parse().context("the code should start with a number")?;
        let w = |s: &str| -> Result<String> {
            let s = s.to_ascii_lowercase();
            if WORDS.contains(&s.as_str()) { Ok(s) } else { Err(anyhow!("'{s}' isn't one of the code words")) }
        };
        Ok(Self { nameplate, words: parts[1..].iter().map(|p| w(p)).collect::<Result<_>>()? })
    }
    /// The words alone, the secret part.
    pub fn secret(&self) -> String {
        self.words.join("-")
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.nameplate, self.words.join("-"))
    }
}

/// What pairing yields.
#[derive(Debug, Clone)]
pub struct Paired {
    /// Room id (hex) both sides derived; the relay URL is `<worker>/p/<room>/`.
    pub room: String,
    /// The other side's iroh endpoint id, authenticated by the shared key.
    pub peer: EndpointId,
    /// "host" or "join".
    pub role: &'static str,
    /// Whether the other side is a browser.
    pub peer_is_browser: bool,
}

/// A mailbox connection: text frames in and out. Native and browser implement this.
#[allow(async_fn_in_trait)]
pub trait MailboxSocket {
    async fn send(&mut self, text: String) -> Result<()>;
    async fn recv(&mut self) -> Result<String>;
}

/// The mailbox over HTTPS polling, for networks that break WebSockets.
pub struct PollMailbox {
    base: String,
    token: String,
    buf: std::collections::VecDeque<String>,
}

impl PollMailbox {
    /// `base` is `<worker>/pair/<nameplate>`.
    pub async fn join(base: &str) -> Result<Self> {
        let v = crate::platform::http_post_json(&format!("{base}/join"), &serde_json::json!({})).await?;
        let token = v["token"].as_str().ok_or_else(|| anyhow!("no token"))?.to_string();
        Ok(Self { base: base.to_string(), token, buf: Default::default() })
    }
}

impl MailboxSocket for PollMailbox {
    async fn send(&mut self, text: String) -> Result<()> {
        let url = format!("{}/send?token={}", self.base, self.token);
        crate::platform::http_post_bytes(&url, text.into_bytes()).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<String> {
        loop {
            if let Some(m) = self.buf.pop_front() {
                return Ok(m);
            }
            let url = format!("{}/recv?token={}&wait=20000", self.base, self.token);
            let v = crate::platform::http_get_json(&url).await?;
            for m in v.as_array().cloned().unwrap_or_default() {
                if let Some(t) = m.as_str() {
                    self.buf.push_back(t.to_string());
                }
            }
        }
    }
}

/// Either kind of mailbox connection.
pub enum AnyMailbox {
    WebSocket(crate::platform::Mailbox),
    Polling(PollMailbox),
}

impl MailboxSocket for AnyMailbox {
    async fn send(&mut self, text: String) -> Result<()> {
        match self {
            Self::WebSocket(m) => m.send(text).await,
            Self::Polling(m) => m.send(text).await,
        }
    }
    async fn recv(&mut self) -> Result<String> {
        match self {
            Self::WebSocket(m) => m.recv().await,
            Self::Polling(m) => m.recv().await,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Wire {
    Welcome { side: u32, peer_present: bool },
    PeerJoined,
    Msg { phase: String, body: String },
    /// `room`, `me` and `peer` (hex) let the Worker create the room for exactly these two
    /// endpoints once both sides report the same pairing. The Worker sees all three in the
    /// relay anyway.
    Outcome {
        result: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        me: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
    },
    /// The Worker created the room: its relay now admits the two endpoints, and only them.
    Minted,
    Error { message: String },
}

async fn recv_msg<S: MailboxSocket>(s: &mut S, want_phase: &str) -> Result<String> {
    loop {
        let t = s.recv().await?;
        match serde_json::from_str::<Wire>(&t) {
            Ok(Wire::Msg { phase, body }) if phase == want_phase => return Ok(body),
            Ok(Wire::Error { message }) => bail!("mailbox: {message}"),
            // The other side found our words wrong (it reports that before it sends `addr`).
            Ok(Wire::Outcome { result, .. }) if result == "bad_code" => return Err(anyhow::Error::new(BadCode)),
            _ => continue,
        }
    }
}

async fn send_msg<S: MailboxSocket>(s: &mut S, phase: &str, body: String) -> Result<()> {
    s.send(serde_json::to_string(&Wire::Msg { phase: phase.into(), body })?).await
}

/// How long to wait for the Worker to confirm the room exists. A Worker from before rooms
/// were minted never does: carry on after this.
const MINT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Run the pairing protocol on an open mailbox socket, with `password` the whole secret
/// both sides know (a short code, or an invite's id and secret).
pub async fn run<S: MailboxSocket>(
    sock: &mut S,
    password: &str,
    host: bool,
    me: EndpointId,
    me_is_browser: bool,
) -> Result<Paired> {
    let pw = Password::new(password.as_bytes());
    let id = Identity::new(b"hp2p/pair/v1");
    let (state, outbound) = Spake2::<Ed25519Group>::start_symmetric(&pw, &id);
    send_msg(sock, "pake", data_encoding::HEXLOWER.encode(&outbound)).await?;
    let theirs = data_encoding::HEXLOWER.decode(recv_msg(sock, "pake").await?.as_bytes())?;
    let key = state.finish(&theirs).map_err(|e| anyhow!("pairing failed: {e:?}"))?;

    let hk = Hkdf::<Sha256>::new(None, &key);
    let mut room = [0u8; 16];
    hk.expand(b"room", &mut room).map_err(|_| anyhow!("hkdf"))?;
    let (mine_label, theirs_label) = if host { (b"host" as &[u8], b"join" as &[u8]) } else { (b"join" as &[u8], b"host" as &[u8]) };
    let k = |label: &[u8]| -> Result<ChaCha20Poly1305> {
        let mut kb = [0u8; 32];
        hk.expand(label, &mut kb).map_err(|_| anyhow!("hkdf"))?;
        Ok(ChaCha20Poly1305::new(&kb.into()))
    };
    // One message per direction with its own key, so a fixed nonce is safe.
    let nonce = Nonce::default();
    let sealed = k(mine_label)?
        .encrypt(&nonce, Payload { msg: &[&me.as_bytes()[..], &[me_is_browser as u8]].concat(), aad: b"endpoint-id" })
        .map_err(|_| anyhow!("encrypt"))?;
    // The joining side confirms the key first: the host checks the joiner's `addr` before it
    // sends its own. Otherwise a guesser could take the host's `addr`, test its guess
    // offline (does it decrypt?), and leave before its own reached the host, which would
    // then never count the guess.
    let sealed = data_encoding::HEXLOWER.encode(&sealed);
    if !host {
        send_msg(sock, "addr", sealed.clone()).await?;
    }
    let body = data_encoding::HEXLOWER.decode(recv_msg(sock, "addr").await?.as_bytes())?;
    let opened = match k(theirs_label)?.decrypt(&nonce, Payload { msg: &body, aad: b"endpoint-id" }) {
        Ok(o) => o,
        Err(_) => {
            let _ = sock
                .send(serde_json::to_string(&Wire::Outcome { result: "bad_code".into(), room: None, me: None, peer: None })?)
                .await;
            return Err(anyhow::Error::new(BadCode));
        }
    };
    if host {
        send_msg(sock, "addr", sealed).await?;
    }
    if opened.len() != 33 {
        bail!("pairing failed: bad message");
    }
    let peer_bytes: [u8; 32] = opened[..32].try_into().context("bad endpoint id")?;
    let peer = EndpointId::from_bytes(&peer_bytes)?;
    let room = data_encoding::HEXLOWER.encode(&room);
    let ok = Wire::Outcome { result: "ok".into(), room: Some(room.clone()), me: Some(me.to_string()), peer: Some(peer.to_string()) };
    let _ = sock.send(serde_json::to_string(&ok)?).await;
    // Don't dial the room before the Worker has created it.
    let minted = async {
        loop {
            match sock.recv().await.ok().and_then(|t| serde_json::from_str::<Wire>(&t).ok()) {
                Some(Wire::Minted) => return true,
                Some(Wire::Error { .. }) | None => return false,
                _ => continue,
            }
        }
    };
    if crate::session::timeout(MINT_WAIT, minted).await != Some(true) {
        tracing::info!("the Worker didn't confirm the room; carrying on");
    }
    Ok(Paired { room, peer, role: if host { "host" } else { "join" }, peer_is_browser: opened[32] == 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn words_unique() {
        let mut w = WORDS.to_vec();
        w.sort();
        w.dedup();
        assert_eq!(w.len(), 256);
    }
    #[test]
    fn code_roundtrip() {
        let c = Code::random(42, PAIR_WORDS);
        assert_eq!(c.words.len(), 4);
        assert_eq!(Code::parse(&c.to_string()).unwrap(), c);
        assert!(Code::parse("42 Maple otter").is_err(), "two words: an older build's code");
        assert_eq!(Code::parse("42 Maple otter tiger").unwrap().words.len(), 3);
        assert!(Code::parse("42-maple").is_err());
        assert!(Code::parse("42-maple-otter-x").is_err());
        assert!(Code::parse("1-acid-acid-acid-acid-acid-acid-acid-acid-acid").is_err());
    }

    /// Two ends of a mailbox, joined directly.
    struct Pipe(tokio::sync::mpsc::UnboundedSender<String>, tokio::sync::mpsc::UnboundedReceiver<String>);
    impl MailboxSocket for Pipe {
        async fn send(&mut self, text: String) -> Result<()> {
            self.0.send(text).map_err(|_| anyhow!("closed"))
        }
        async fn recv(&mut self) -> Result<String> {
            self.1.recv().await.ok_or_else(|| anyhow!("closed"))
        }
    }
    fn pipe() -> (Pipe, Pipe) {
        let (a, b) = (tokio::sync::mpsc::unbounded_channel(), tokio::sync::mpsc::unbounded_channel());
        (Pipe(a.0, b.1), Pipe(b.0, a.1))
    }
    fn endpoint() -> EndpointId {
        iroh::SecretKey::generate().public()
    }

    #[tokio::test]
    async fn wrong_words_fail_as_bad_code_on_both_sides() {
        let (mut h, mut j) = pipe();
        let host = tokio::spawn(async move { run(&mut h, "pw:right", true, endpoint(), false).await });
        let e = run(&mut j, "pw:wrong", false, endpoint(), false).await.unwrap_err();
        assert!(is_bad_code(&e), "{e:#}");
        assert!(is_bad_code(&host.await.unwrap().unwrap_err()));
    }

    #[tokio::test]
    async fn the_host_never_confirms_first() {
        // A guesser runs SPAKE2, then waits for the host's `addr` to test its guess offline.
        let (mut h, mut j) = pipe();
        let host = tokio::spawn(async move { run(&mut h, "pw:right", true, endpoint(), false).await });
        let pw = Password::new(b"pw:guess");
        let (_state, out) = Spake2::<Ed25519Group>::start_symmetric(&pw, &Identity::new(b"hp2p/pair/v1"));
        send_msg(&mut j, "pake", data_encoding::HEXLOWER.encode(&out)).await.unwrap();
        recv_msg(&mut j, "pake").await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_millis(500), recv_msg(&mut j, "addr")).await;
        assert!(got.is_err(), "the host sent its addr before the joiner confirmed");
        // The guesser leaves having learnt nothing; the host just sees it go.
        drop(j);
        assert!(!is_bad_code(&host.await.unwrap().unwrap_err()));
    }
}

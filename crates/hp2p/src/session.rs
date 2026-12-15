//! A session between two paired devices: start on the Worker relay, then upgrade.
//!
//! 1. Pair with a short code (see [`crate::pairing`]). Both sides derive the room.
//! 2. Both sides use `<worker>/p/<room>/` as their only iroh relay. The joiner dials the
//!    host through it, so the session is up as soon as the relay is reachable (WebSocket).
//! 3. In the background the joiner offers WebRTC over a stream on the session. When the
//!    data channel opens, the joiner tells iroh about the new path and QUIC multipath moves
//!    the traffic over; streams keep going without interruption. If WebRTC fails the
//!    session simply stays on the relay.
//! 4. Each side posts a connection report to the Worker: routes tried and what happened.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr,
    endpoint::{Connection, RecvStream, SendStream, presets},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};
use web_time::Instant;

use crate::{
    invite::{Invite, InviteSpec, Lobby, Ticket},
    netinfo::{NetInfo, Step},
    pairing::{AnyMailbox, Paired, PollMailbox},
    poll::{POLL_TRANSPORT_ID, PollRelay, poll_transport_addr},
    platform::{self, RtcPeer},
    report::{ConnState, ConnectionReport, IceSummary, PairStat, RouteState},
    signal::{self, MAX_PROTO_NAME, STREAM_APP, STREAM_HELLO, STREAM_NETINFO, STREAM_PROTO, STREAM_SIGNAL, SignalMsg},
    transport::{DataChannelTransport, WEBRTC_TRANSPORT_ID, webrtc_transport_addr},
};

pub const ALPN: &[u8] = b"hp2p/session/0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceServer {
    #[serde(deserialize_with = "one_or_many")]
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

fn one_or_many<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        One(String),
        Many(Vec<String>),
    }
    Ok(match V::deserialize(d)? {
        V::One(s) => vec![s],
        V::Many(v) => v,
    })
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Base URL of the connection manager Worker, e.g. `https://hp2p.example.com`.
    pub worker: String,
    /// Try to upgrade to a WebRTC data channel.
    pub webrtc: bool,
    /// Native only: let iroh also try its own direct UDP paths (hole punching).
    pub iroh_direct: bool,
    /// How long to give WebRTC before reporting it as failed.
    pub webrtc_timeout: Duration,
    /// How long to wait for the relay WebSocket before falling back to HTTPS polling.
    pub websocket_timeout: Duration,
    /// Native only: send all Worker traffic through this HTTP proxy (`http://host:port`).
    pub proxy: Option<String>,
    /// This device's long-term key. Pass the same key to keep the same identity across
    /// sessions; a fresh one is made when this is `None`.
    pub secret_key: Option<SecretKey>,
}

impl Options {
    pub fn new(worker: impl Into<String>) -> Self {
        Self { worker: worker.into(), webrtc: true, iroh_direct: true, webrtc_timeout: Duration::from_secs(15), websocket_timeout: Duration::from_secs(3), proxy: None, secret_key: None }
    }
    /// The Worker's base URL; [`crate::DEFAULT_WORKER`] when none was given.
    pub fn base(&self) -> String {
        let w = if self.worker.trim().is_empty() { crate::DEFAULT_WORKER } else { self.worker.as_str() };
        w.trim_end_matches('/').to_string()
    }
    pub(crate) fn ws_base(&self) -> String {
        let b = self.base();
        if let Some(r) = b.strip_prefix("https://") { format!("wss://{r}") }
        else if let Some(r) = b.strip_prefix("http://") { format!("ws://{r}") }
        else { b }
    }
}

pub(crate) const IS_BROWSER: bool = cfg!(target_family = "wasm");

/// Host side, after the code is known and before the other side has typed it: a one-use
/// invite that lasts ten minutes (see [`crate::invite`]).
pub struct Hosting {
    /// The code to show: `482-maple-otter-tiger-pearl`.
    pub code: String,
    pub invite: Invite,
    lobby: Lobby,
    opts: Options,
}

/// The pairing mailbox: WebSocket first, HTTPS polling if that doesn't open in time.
/// Native only: every HTTP and WebSocket request to the Worker goes via `opts.proxy`,
/// pairing included.
pub(crate) fn use_proxy(_opts: &Options) {
    #[cfg(not(target_family = "wasm"))]
    if let Some(p) = proxy_for(_opts) {
        platform::set_proxy(&p);
    }
}

/// The HTTP proxy for the Worker: the one given, or else the system's (HTTPS_PROXY, then
/// ALL_PROXY) unless NO_PROXY names the Worker's host, as on most company networks.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn proxy_for(opts: &Options) -> Option<String> {
    if opts.proxy.is_some() {
        return opts.proxy.clone();
    }
    let base = opts.base();
    let host = url::Url::parse(&base).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let no_proxy = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")).unwrap_or_default();
    if no_proxy_matches(&no_proxy, &host) { None } else { system_proxy() }
}

/// Whether `host` is excluded by a NO_PROXY list: `*`, exact names, and domain suffixes
/// (`example.com`, `.example.com`), the way curl reads it.
#[cfg(not(target_family = "wasm"))]
fn no_proxy_matches(list: &str, host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    list.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).any(|e| {
        // `host:port` names the host; a bare IPv6 address has more than one colon.
        let e = match e.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => e.as_str(),
        };
        let e = e.trim_start_matches("*.").trim_start_matches('.');
        e == "*" || host == e || host.ends_with(&format!(".{e}"))
    })
}

/// `path` is the mailbox under the Worker, e.g. `pair/42`.
pub(crate) async fn open_mailbox(opts: &Options, path: &str) -> Result<AnyMailbox> {
    use_proxy(opts);
    let url = format!("{}/{path}", opts.ws_base());
    let ws = platform::mailbox_connect(&url);
    match n0_future_timeout(opts.websocket_timeout, ws).await {
        Some(Ok(m)) => return Ok(AnyMailbox::WebSocket(m)),
        Some(Err(e)) => tracing::info!("pairing mailbox WebSocket failed, polling instead: {e:#}"),
        None => tracing::info!("pairing mailbox WebSocket timed out, polling instead"),
    }
    Ok(AnyMailbox::Polling(PollMailbox::join(&format!("{}/{path}", opts.base())).await?))
}

/// Make a code to show now (a one-use invite for ten minutes). Show `code` (or
/// [`Hosting::link`]) to the user, then call [`Hosting::wait`].
pub async fn host(opts: Options) -> Result<Hosting> {
    let invite = crate::invite::create(&opts, &InviteSpec::pair_now()).await?;
    let lobby = Lobby::new(&opts, &invite);
    Ok(Hosting { code: invite.code(), invite, lobby, opts })
}

impl Hosting {
    /// The link to show instead of the code: it carries a long secret.
    pub fn link(&self) -> String {
        self.invite.link()
    }
    /// The link's `#` fragment, for a page that makes its own link.
    pub fn fragment(&self) -> String {
        self.invite.fragment()
    }

    /// Wait for the other device, and pair. A wrong code doesn't end it: the code stays
    /// good until it's used or expires, and wrong guesses only slow it down
    /// (see [`crate::Invite::locked`]).
    pub async fn wait(mut self) -> Result<Session> {
        let expires = Duration::from_secs(self.invite.expires_at.saturating_sub(
            web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        ));
        let r = timeout(expires, async {
            loop {
                let knock = self.lobby.next().await?;
                if !self.invite.may_answer() {
                    tracing::info!("ignored a knock: too many wrong codes lately");
                    continue;
                }
                let r = Box::pin(crate::invite::answer(&self.opts, &self.invite, &knock)).await;
                self.invite.record(&r);
                match r {
                    Ok(s) => return Ok(s),
                    Err(e) => tracing::info!("a try to pair failed: {e:#}"),
                }
            }
        })
        .await
        .unwrap_or_else(|| Err(anyhow!("the code expired before anyone used it")));
        let _ = crate::invite::revoke(&self.opts, &self.invite).await;
        r
    }
}

/// Join with a code the other side shows, or an invite (code or link).
pub async fn join(opts: Options, code: &str) -> Result<Session> {
    let ticket = Ticket::parse(code).context(crate::errors::Stage("pairing"))?;
    Box::pin(crate::invite::redeem(opts, &ticket)).await
}

/// A pairing to keep: enough to reconnect later with no code. Both sides pin each other's
/// key, and the room id came from the pairing secret, so the Worker can't join or swap in
/// another device. It holds this device's secret key: store it like a password.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairRecord {
    /// Connection manager the pair uses.
    pub worker: String,
    /// Room id (hex) derived at pairing.
    pub room: String,
    /// This device's secret key (hex).
    pub secret_key: String,
    /// The other device's endpoint id (hex), pinned at pairing.
    pub peer: String,
    pub peer_is_browser: bool,
    /// "host" listens for the other side, "join" dials it.
    pub role: String,
    /// Unix seconds when the pair was made.
    pub paired_at: u64,
    /// What the other device said it is, e.g. "Safari 26 on iPhone" or "hp2p app on Linux".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_device: Option<String>,
    /// Unix seconds when this session to it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<u64>,
    /// Route the last session was on when this record was taken: "webrtc",
    /// "iroh-direct-udp", "relay-websocket"...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_route: Option<String>,
    /// Its connection state then ("direct", "turn", "relay-only"...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_state: Option<String>,
    /// Protocols the other device may open on this one (see [`crate::Node`]), each a name
    /// or a prefix ending in `*` (`"rb/*"`). None means all of them, as in records from
    /// before grants. Local policy: the other device never sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<Vec<String>>,
    /// Paired through a security key ([`crate::key`]): the other device's id in the key's
    /// group, or `"visitor"` for a device that touched the key without enrolling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_device: Option<String>,
}

/// The secret key never goes into logs.
impl std::fmt::Debug for PairRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairRecord")
            .field("worker", &self.worker)
            .field("room", &self.room)
            .field("secret_key", &"<hidden>")
            .field("peer", &self.peer)
            .field("peer_is_browser", &self.peer_is_browser)
            .field("role", &self.role)
            .field("paired_at", &self.paired_at)
            .field("peer_device", &self.peer_device)
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

impl PairRecord {
    /// Whether the other device may open `proto` here.
    /// The group hello ([`crate::group::PROTO`]) is always allowed: it is how a revoked
    /// device is turned away, so a grant can't switch it off.
    pub fn allows(&self, proto: &str) -> bool {
        if proto == crate::group::PROTO {
            return true;
        }
        match &self.grants {
            None => true,
            Some(g) => g.iter().any(|p| match p.strip_suffix('*') {
                Some(prefix) => proto.starts_with(prefix),
                None => p == proto,
            }),
        }
    }
}

impl PairRecord {
    fn paired(&self) -> Result<Paired> {
        let role = match self.role.as_str() {
            "host" => "host",
            "join" => "join",
            r => bail!("unknown role {r}"),
        };
        Ok(Paired { room: self.room.clone(), peer: self.peer.parse()?, role, peer_is_browser: self.peer_is_browser })
    }
    fn secret(&self) -> Result<SecretKey> {
        let b: [u8; 32] = data_encoding::HEXLOWER
            .decode(self.secret_key.as_bytes())?
            .try_into()
            .map_err(|_| anyhow!("bad secret key"))?;
        Ok(SecretKey::from_bytes(&b))
    }
}

/// Reconnect to a device paired earlier, with no code. The side that hosted the pairing
/// waits; the side that joined dials. Only the pinned peer is accepted.
pub async fn reconnect(mut opts: Options, record: &PairRecord) -> Result<Session> {
    if opts.worker.is_empty() {
        opts.worker = record.worker.clone();
    }
    let local = crate::errors::Stage("local");
    let sk = record.secret().context(local)?;
    let mut s = Session::establish_with(opts, sk, record.paired().context(local)?, Some(record))
        .await
        .context(crate::errors::Stage("relay"))?;
    s.saved = true;
    Ok(s)
}

/// A live session.
pub struct Session {
    pub endpoint: Endpoint,
    pub conn: Connection,
    pub peer: EndpointId,
    pub room_url: RelayUrl,
    pub role: &'static str,
    /// True when this session came from a saved pairing rather than a code.
    pub saved: bool,
    record: PairRecord,
    /// What the peer said it is, once its hello arrives.
    peer_device: Arc<Mutex<Option<String>>>,
    report: Arc<Mutex<ConnectionReport>>,
    app_streams: tokio::sync::Mutex<mpsc::Receiver<(SendStream, RecvStream)>>,
    /// Streams the peer opened for a named protocol, with the name.
    proto_streams: tokio::sync::Mutex<mpsc::Receiver<(String, SendStream, RecvStream)>>,
    events: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
    ctx: Ctx,
    /// What [`Session::take_newer`] needs to run a newer connection on the same endpoint.
    setup: Setup,
    /// Host: a newer connection from the same peer, which ended this session.
    newer: Arc<Mutex<Option<Connection>>>,
}

/// Everything a session is built from apart from its connection.
#[derive(Clone)]
struct Setup {
    opts: Options,
    sk: SecretKey,
    paired: Paired,
    record: PairRecord,
    endpoint: Endpoint,
    transport: DataChannelTransport,
    room_url: RelayUrl,
    public: Arc<Mutex<serde_json::Value>>,
    /// The report as it stood when the connection came up (routes tried so far).
    report: ConnectionReport,
    polling: bool,
    /// Installed apps: this device's network, from the STUN probe.
    net: Option<NetInfo>,
}

/// How long the joiner waits for the host to answer before giving up on this try.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Host side: keep accepting on the session's endpoint. The paired peer connecting again
/// means its old connection is dead even if QUIC hasn't noticed yet (that takes up to
/// [`SESSION_GRACE`]): keep the new connection and close the old one. Anyone else is
/// turned away, as when the session started.
async fn watch_newer(endpoint: Endpoint, peer: EndpointId, current: Connection, slot: Arc<Mutex<Option<Connection>>>) {
    use futures::future::{Either, select};
    loop {
        let incoming = {
            let accept = std::pin::pin!(endpoint.accept());
            let closed = std::pin::pin!(current.closed());
            match select(accept, closed).await {
                Either::Left((Some(inc), _)) => inc,
                _ => return,
            }
        };
        let c = match incoming.await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("incoming failed: {e}");
                continue;
            }
        };
        if c.remote_id() != peer {
            c.close(1u32.into(), b"not paired");
            continue;
        }
        *slot.lock().unwrap() = Some(c);
        current.close(2u32.into(), b"replaced by a newer connection");
        return;
    }
}

#[derive(Clone)]
struct Ctx {
    opts: Options,
    endpoint: Endpoint,
    conn: Connection,
    sk: SecretKey,
    peer: EndpointId,
    room_url: RelayUrl,
    transport: DataChannelTransport,
    report: Arc<Mutex<ConnectionReport>>,
    events: mpsc::UnboundedSender<String>,
    started: Instant,
    peer_device: Arc<Mutex<Option<String>>>,
    /// The WebRTC pair in use with addresses and ports, for this device's own page only.
    path: Arc<Mutex<Option<serde_json::Value>>>,
    /// Installed apps: this device's public address candidates (STUN and what the Worker
    /// saw), for this device's own status and debug report only.
    public: Arc<Mutex<serde_json::Value>>,
    /// Wakes the WebRTC driver to try again now (direct path lost, network changed).
    retry: Arc<Notify>,
    /// The state changed after the first report went out: send another.
    changed: Arc<Notify>,
    /// The WebRTC connection carrying the session now. A newer one closes it, so a session
    /// that re-offers after losing its path doesn't keep every earlier connection open.
    rtc: Arc<Mutex<Option<Arc<RtcPeer>>>>,
    /// ICE servers, kept while their TURN credentials are fresh, so a retry every few
    /// seconds doesn't ask the Worker (and Cloudflare's TURN API) each time.
    ice: Arc<Mutex<Option<(Instant, Vec<IceServer>, String)>>>,
    /// The steps this session took, for the sequence diagram. This device only.
    timeline: Arc<Mutex<Vec<Step>>>,
    /// This device's network, and the other device's as it said.
    net: Arc<Mutex<Option<NetInfo>>>,
    peer_net: Arc<Mutex<Option<NetInfo>>>,
    /// The latest WebRTC attempt's SDPs (local, remote) and candidate pairs, with addresses,
    /// for this device's own page.
    sdps: Arc<Mutex<Option<(String, String)>>>,
    pairs: Arc<Mutex<Vec<PairStat>>>,
}

/// "1 candidate", "3 candidates".
fn candidates_n(sdp: &str) -> String {
    match crate::netinfo::candidates(sdp).len() {
        1 => "1 candidate".into(),
        n => format!("{n} candidates"),
    }
}

/// Milliseconds since the Unix epoch.
fn epoch_ms() -> f64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

/// Steps kept: the first ones (how the session came up), then the latest.
const TIMELINE_HEAD: usize = 60;
const TIMELINE_MAX: usize = 200;

impl Ctx {
    /// Note a step for the sequence diagram: `from` and `to` are "this", "worker", "stun",
    /// "turn" or "peer"; `kind` is how to draw it (see [`Step`]).
    fn step(&self, from: &str, to: &str, label: impl Into<String>, kind: &str) {
        self.step_at(epoch_ms(), from, to, label, kind);
    }

    fn step_at(&self, at: f64, from: &str, to: &str, label: impl Into<String>, kind: &str) {
        let mut t = self.timeline.lock().unwrap();
        if t.len() >= TIMELINE_MAX {
            t.remove(TIMELINE_HEAD);
        }
        t.push(Step { at, from: from.into(), to: to.into(), label: label.into(), kind: kind.into() });
    }

    fn event(&self, s: impl Into<String>) {
        let s = s.into();
        tracing::info!("{s}");
        crate::errors::log(s.clone());
        let _ = self.events.send(s);
    }

    /// Move the session's state machine to `to`, and say so.
    fn transition(&self, to: ConnState, why: impl Into<Option<String>>) {
        let why = why.into();
        let (from, moved) = {
            let mut r = self.report.lock().unwrap();
            let from = if r.history.is_empty() { "start" } else { r.state.as_str() };
            (from, r.transition(to, why.clone()))
        };
        if moved {
            self.step("this", "this", format!("state: {}", to.as_str()), "note");
            let why = why.map(|w| format!(" ({w})")).unwrap_or_default();
            self.event(format!("state: {from} -> {}{why}", to.as_str()));
            self.changed.notify_one();
        }
    }

    fn closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
}

/// How long a session survives with nothing heard from the other device (a locked phone,
/// a network switch, a laptop lid closed for a moment). Within it the same session carries
/// on, open streams included; after it, the apps reconnect from the saved pairing.
pub const SESSION_GRACE: Duration = Duration::from_secs(120);

/// How often an idle session pings, at most, over the relay. Each ping wakes the relay's
/// Durable Object, so between pings it can sleep. Well inside [`SESSION_GRACE`] and inside
/// the time Cloudflare lets a quiet WebSocket stay open.
pub const IDLE_KEEPALIVE: Duration = Duration::from_secs(50);

/// The system's HTTP proxy for HTTPS, from the usual environment variables.
#[cfg(not(target_family = "wasm"))]
fn system_proxy() -> Option<String> {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| v.starts_with("http://") || v.starts_with("https://")))
}

/// How often a direct path (iroh UDP or WebRTC) is pinged when nothing else is sent on it,
/// and how long it may stay silent before the session leaves it for another path. iroh's
/// own are 5 s and 15 s, which stalled a session for about 20 s when its direct path died
/// without a word (test/nat, "cut"); youros's pipe notices in 3 s. The relay path keeps its
/// own slow keep-alive (vendored iroh), so this costs the relay nothing.
pub const PATH_KEEPALIVE: Duration = Duration::from_secs(1);
pub const PATH_IDLE: Duration = Duration::from_secs(4);

/// Seconds to wait before WebRTC attempt n+1 after n failures in a row. After the last
/// one, it keeps trying every [`WEBRTC_RETRY_EVERY`], and at once when nudged (the page
/// came back, the network changed, a direct path was lost).
const WEBRTC_BACKOFF: [u64; 4] = [5, 10, 20, 40];
/// After the backoff: one more WebRTC attempt this often, for as long as the session
/// lasts. A network that blocked WebRTC may stop blocking it (a hotspot dropped, a VPN
/// off) without any change this device can see.
const WEBRTC_RETRY_EVERY: Duration = Duration::from_secs(120);
/// A WebRTC path lost sooner than this after it opened counts as a failed attempt.
const LOST_SOON: Duration = Duration::from_secs(30);
/// Connection reports a session sends at most: the first once things settle, then one
/// per state change (no more than one every few seconds).
const MAX_REPORTS: u32 = 8;
/// While TURN carries the session, try a direct-only WebRTC connection again this many
/// seconds after TURN took over (and whenever the network changes or the page comes back),
/// then every [`WEBRTC_RETRY_EVERY`]. Early and often, since TURN often takes over because
/// a direct path dropped for a moment (test/nat, "cut").
const DIRECT_PROBES: [u64; 6] = [5, 10, 20, 30, 60, 120];
/// How long a direct-only probe gets. A direct pair connects in a second or two when it
/// can, and ICE gives up on a pair that got no answer for about 8 s anyway, so a long
/// probe only delays the next one.
const DIRECT_PROBE_TIMEOUT: Duration = Duration::from_secs(8);

/// The room's relay, without QUIC address discovery: the Worker speaks the relay protocol
/// over HTTPS only, and a QAD probe would just time out and hold up the first connection.
fn relay_map(url: &RelayUrl) -> iroh::RelayMap {
    let mut cfg = iroh::RelayConfig::from(url.clone());
    cfg.quic = None;
    iroh::RelayMap::from(cfg)
}

/// `f`'s output, or None if it takes longer than `d`. Works in browsers too.
pub async fn timeout<F: std::future::Future>(d: Duration, f: F) -> Option<F::Output> {
    n0_future_timeout(d, f).await
}

async fn n0_future_timeout<F: std::future::Future>(d: Duration, f: F) -> Option<F::Output> {
    use futures::future::{Either, select};
    let f = std::pin::pin!(f);
    let t = std::pin::pin!(platform::sleep(d));
    match select(f, t).await {
        Either::Left((v, _)) => Some(v),
        Either::Right(_) => None,
    }
}

fn route_of(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Relay(_) => "relay-websocket".into(),
        TransportAddr::Ip(_) => "iroh-direct-udp".into(),
        TransportAddr::Custom(c) if c.id() == WEBRTC_TRANSPORT_ID => "webrtc".into(),
        TransportAddr::Custom(c) if c.id() == POLL_TRANSPORT_ID => "relay-polling".into(),
        TransportAddr::Custom(c) => format!("custom-{:x}", c.id()),
        _ => "other".into(),
    }
}

impl Session {
    pub(crate) async fn establish(opts: Options, sk: SecretKey, paired: Paired) -> Result<Session> {
        Self::establish_with(opts, sk, paired, None).await
    }

    /// `prev`: the saved pairing being reconnected, so its history carries over.
    async fn establish_with(opts: Options, sk: SecretKey, paired: Paired, prev: Option<&PairRecord>) -> Result<Session> {
        let room_url: RelayUrl = format!("{}/p/{}/", opts.base(), paired.room).parse()?;
        let now = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let record = PairRecord {
            worker: opts.base(),
            room: paired.room.clone(),
            secret_key: data_encoding::HEXLOWER.encode(&sk.to_bytes()),
            peer: paired.peer.to_string(),
            peer_is_browser: paired.peer_is_browser,
            role: paired.role.to_string(),
            paired_at: prev.map(|p| p.paired_at).filter(|t| *t > 0).unwrap_or(now),
            peer_device: prev.and_then(|p| p.peer_device.clone()),
            last_connected_at: Some(now),
            last_route: None,
            last_state: None,
            grants: prev.and_then(|p| p.grants.clone()),
            key_device: prev.and_then(|p| p.key_device.clone()),
        };
        let me = sk.public();
        // HTTPS polling goes through the Worker like the relay does: pace it like the relay
        // (vendored iroh), not like a direct path.
        iroh::endpoint::transports::treat_custom_transport_as_relay(POLL_TRANSPORT_ID);
        let transport = DataChannelTransport::new(me);
        let poll = PollRelay::new(me);
        let proxy: Option<String> = {
            #[cfg(not(target_family = "wasm"))]
            {
                proxy_for(&opts)
            }
            #[cfg(target_family = "wasm")]
            {
                None
            }
        };
        // Installed apps: ask Cloudflare's STUN server for this device's public address,
        // from the UDP port iroh is about to bind, so iroh can offer it to the other app
        // for hole punching (the Worker relay can't answer iroh's own address check).
        #[cfg(not(target_family = "wasm"))]
        let probe = if opts.iroh_direct { Some(crate::stun::probe().await) } else { None };
        let public = Arc::new(Mutex::new(serde_json::Value::Null));
        let builder = |fixed_port: Option<u16>| -> Result<iroh::endpoint::Builder> {
            #[allow(unused_mut)]
            let mut b = Endpoint::builder(presets::Minimal)
                .crypto_provider(crypto_provider())
                .secret_key(sk.clone())
                .relay_mode(RelayMode::Custom(relay_map(&room_url)))
                .add_custom_transport(Arc::new(transport.clone()))
                .add_custom_transport(Arc::new(poll.clone()))
                .alpns(vec![ALPN.to_vec()])
                .transport_config(
                    iroh::endpoint::QuicTransportConfig::builder()
                        .max_idle_timeout(Some(SESSION_GRACE.try_into().expect("grace fits")))
                        // The whole connection is pinged only this often when nothing else is
                        // sent. Direct paths keep their own 5 s keepalive, and the relay path
                        // has its own slower one (vendored iroh), so an idle session doesn't
                        // wake the relay every few seconds.
                        .keep_alive_interval(IDLE_KEEPALIVE)
                        // A direct path (UDP or WebRTC) that goes silent is left for another
                        // within seconds rather than iroh's 15: see PATH_IDLE.
                        .default_path_keep_alive_interval(PATH_KEEPALIVE)
                        .default_path_max_idle_timeout(PATH_IDLE)
                        .build(),
                );
            #[cfg(target_family = "wasm")]
            let _ = (fixed_port, &proxy);
            #[cfg(not(target_family = "wasm"))]
            {
                if !opts.iroh_direct {
                    b = b.clear_ip_transports();
                } else if let Some(port) = fixed_port {
                    b = b
                        .clear_ip_transports()
                        .bind_addr(std::net::SocketAddr::from(([0, 0, 0, 0], port)))
                        .map_err(|e| anyhow!("{e}"))?
                        .bind_addr_with_opts(
                            std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
                            iroh::endpoint::BindOpts::default().set_is_required(false),
                        )
                        .map_err(|e| anyhow!("{e}"))?;
                }
                // Trust the system's certificate store for the relay, as reqwest does for every
                // other request: a company proxy that inspects TLS signs with its own CA, which
                // iroh's built-in Mozilla roots don't know, and the relay WebSocket then failed
                // and fell back to polling. The session itself is end-to-end QUIC either way.
                b = b.ca_tls_config(iroh::tls::CaTlsConfig::system());
                // An HTTP proxy for everything that goes to the Worker (see proxy_for).
                if let Some(p) = proxy.as_ref() {
                    b = b.proxy_url(p.parse()?);
                    platform::set_proxy(p);
                }
            }
            Ok(b)
        };
        #[cfg(not(target_family = "wasm"))]
        let fixed_port = probe.as_ref().map(|p| p.local_port).filter(|p| *p != 0);
        #[cfg(target_family = "wasm")]
        let fixed_port: Option<u16> = None;
        let endpoint = match builder(fixed_port)?.bind().await {
            Ok(e) => e,
            // The probe's port was taken in the moment between: bind anywhere instead.
            Err(e) if fixed_port.is_some() => {
                tracing::warn!("couldn't bind the probed UDP port ({e}); binding any port");
                builder(None)?.bind().await.context("binding endpoint")?
            }
            Err(e) => return Err(anyhow::Error::from(e).context("binding endpoint")),
        };
        #[cfg(not(target_family = "wasm"))]
        let net = probe.as_ref().map(|p| p.net_info());
        #[cfg(target_family = "wasm")]
        let net: Option<NetInfo> = None;
        #[cfg(not(target_family = "wasm"))]
        if let Some(probe) = probe {
            public_lookup(&opts, &endpoint, probe, proxy.is_some(), public.clone()).await;
        }

        let started = Instant::now();
        let mut report = ConnectionReport {
            pairing: match (IS_BROWSER, paired.peer_is_browser) {
                (false, false) => "b2b",
                (true, true) => "w2w",
                _ => "b2w",
            }
            .into(),
            side: if IS_BROWSER { "browser" } else { "binary" }.into(),
            role: paired.role.into(),
            started_on: "relay-websocket".into(),
            selected: "none".into(),
            t0: Some(started),
            ..Default::default()
        };

        // Routes that will be tried in the background start as pending.
        if IS_BROWSER {
            report.set("iroh-direct-udp", RouteState::Skipped, Some("browsers can't send raw UDP".into()), None);
        } else if opts.iroh_direct {
            report.set("iroh-direct-udp", RouteState::Pending, None, None);
        } else {
            report.set("iroh-direct-udp", RouteState::Skipped, Some("disabled".into()), None);
        }
        if opts.webrtc {
            report.set("webrtc", RouteState::Pending, None, None);
        }

        // The relay WebSocket normally comes up in a few ms. If it doesn't, the network is
        // probably breaking WebSockets (a strict proxy): fall back to HTTPS long-polling.
        let ws_ok = n0_future_timeout(opts.websocket_timeout, endpoint.online()).await.is_some();
        let mut polling = false;
        if ws_ok {
            report.set("relay-websocket", RouteState::Ok, None, None);
        } else {
            report.set(
                "relay-websocket",
                RouteState::Blocked,
                Some(format!("no WebSocket to the Worker within {} ms", opts.websocket_timeout.as_millis())),
                None,
            );
            match poll.start(&room_url, &sk).await {
                Ok(()) => {
                    polling = true;
                    report.started_on = "relay-polling".into();
                    report.set("relay-polling", RouteState::Ok, None, None);
                }
                Err(e) => {
                    report.set("relay-polling", RouteState::Failed, Some(format!("{e:#}")), None);
                    bail!("couldn't reach the Worker by WebSocket or HTTPS polling: {e:#}");
                }
            }
        }
        if !polling {
            report.set("relay-polling", RouteState::Skipped, Some("WebSocket worked".into()), None);
        }
        let conn = if paired.role == "join" {
            let via = if polling { poll_transport_addr(paired.peer) } else { TransportAddr::Relay(room_url.clone()) };
            let addr = EndpointAddr::from_parts(paired.peer, [via]);
            // A host that's up answers in a second or two. Don't wait out the whole
            // session grace for one that isn't: fail, and let the caller try again.
            n0_future_timeout(DIAL_TIMEOUT, endpoint.connect(addr, ALPN))
                .await
                .ok_or_else(|| {
                    anyhow!("the other device didn't answer within {} s; it may be offline", DIAL_TIMEOUT.as_secs())
                })?
                .context("connecting through the relay")?
        } else {
            loop {
                let inc = endpoint.accept().await.ok_or_else(|| anyhow!("endpoint closed"))?;
                let c = match inc.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!("incoming failed: {e}");
                        continue;
                    }
                };
                if c.remote_id() == paired.peer {
                    break c;
                }
                // Only the device we paired with may connect.
                c.close(1u32.into(), b"not paired");
            }
        };
        let setup = Setup { opts, sk, paired, record, endpoint, transport, room_url, public, report, polling, net };
        Ok(Self::start(setup, conn, started, false))
    }

    /// Run a session on a connection that is up: the first one, or (host only) a newer
    /// one the same peer opened on this endpoint, which takes over from the old one.
    fn start(setup: Setup, conn: Connection, started: Instant, resumed: bool) -> Session {
        let Setup { opts, sk, paired, record, endpoint, transport, room_url, public, report, polling, net } =
            setup.clone();
        let mut report = report;
        report.t0 = Some(started);
        let first_byte = started.elapsed().as_secs_f64() * 1000.0;
        report.first_byte_ms = Some(first_byte);
        report.key_exchange = key_exchange(&conn);

        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (app_tx, app_rx) = mpsc::channel(16);
        let (proto_tx, proto_rx) = mpsc::channel(16);
        let ctx = Ctx {
            opts: opts.clone(),
            endpoint: endpoint.clone(),
            conn: conn.clone(),
            sk,
            peer: paired.peer,
            room_url: room_url.clone(),
            transport,
            report: Arc::new(Mutex::new(report)),
            events: ev_tx,
            started,
            retry: Arc::new(Notify::new()),
            changed: Arc::new(Notify::new()),
            rtc: Arc::new(Mutex::new(None)),
            ice: Arc::new(Mutex::new(None)),
            peer_device: Arc::new(Mutex::new(None)),
            path: Arc::new(Mutex::new(None)),
            public,
            timeline: Arc::new(Mutex::new(vec![])),
            net: Arc::new(Mutex::new(net.clone())),
            peer_net: Arc::new(Mutex::new(None)),
            sdps: Arc::new(Mutex::new(None)),
            pairs: Arc::new(Mutex::new(vec![])),
        };
        {
            let begun = epoch_ms() - started.elapsed().as_secs_f64() * 1000.0;
            let how = if polling { "relay over HTTPS polling (443)" } else { "relay WebSocket over TLS (443)" };
            ctx.step_at(begun, "this", "worker", how, "relay");
            let kx = ctx.report.lock().unwrap().key_exchange.clone().unwrap_or_else(|| "TLS 1.3".into());
            ctx.step_at(
                begun + 1.0,
                "this",
                "peer",
                format!("QUIC handshake inside relay frames · TLS 1.3, {kx}"),
                "e2e",
            );
            if resumed {
                ctx.step("peer", "this", "the other device reconnected", "e2e");
            } else {
                ctx.step("peer", "this", format!("session open · first byte after {first_byte:.0} ms"), "e2e");
            }
        }
        ctx.transition(
            ConnState::Relay,
            Some(if polling { "relay over HTTPS polling" } else { "relay over WebSocket" }.to_string()),
        );
        if resumed {
            ctx.event("the other device reconnected; carrying on with its new connection".to_string());
        } else {
            ctx.event(format!(
                "connected through the relay ({}) in {first_byte:.0} ms, key exchange {}",
                if polling { "HTTPS polling" } else { "WebSocket" },
                ctx.report.lock().unwrap().key_exchange.as_deref().unwrap_or("unknown"),
            ));
        }

        // Accept loop: signal streams and app streams. Each stream's header is read in a
        // task of its own, with a deadline, so one stream that stalls (or an app that's slow
        // to take its streams) never holds up the others, WebRTC signalling included.
        {
            let ctx = ctx.clone();
            platform::spawn(async move {
                loop {
                    let Ok((send, recv)) = ctx.conn.accept_bi().await else { break };
                    let (ctx, app_tx, proto_tx) = (ctx.clone(), app_tx.clone(), proto_tx.clone());
                    platform::spawn(async move {
                        let mut recv = recv;
                        let mut tag = [0u8; 1];
                        match n0_future_timeout(STREAM_HEADER_WAIT, recv.read_exact(&mut tag)).await {
                            Some(Ok(())) => {}
                            _ => return,
                        }
                        match tag[0] {
                            STREAM_SIGNAL => {
                                if let Err(e) = answer_webrtc(&ctx, send, recv).await {
                                    ctx.event(format!("webrtc: {e:#}"));
                                }
                            }
                            STREAM_HELLO => read_hello(&ctx, send, recv).await,
                            STREAM_NETINFO => read_net_info(&ctx, send, recv).await,
                            STREAM_APP => {
                                let _ = app_tx.send((send, recv)).await;
                            }
                            STREAM_PROTO => {
                                let Some(Some(name)) = n0_future_timeout(STREAM_HEADER_WAIT, read_proto_name(&mut recv)).await
                                else {
                                    return;
                                };
                                let _ = proto_tx.send((name, send, recv)).await;
                            }
                            _ => {}
                        }
                    });
                }
            });
        }
        // Say what this device is, so the other side's saved pairing can show it.
        {
            let ctx = ctx.clone();
            platform::spawn(async move {
                let hello = async {
                    let (mut send, _recv) = ctx.conn.open_bi().await?;
                    let body = serde_json::to_vec(&signal::Hello { device: platform::device_description() })?;
                    send.write_all(&[STREAM_HELLO]).await?;
                    send.write_all(&(body.len() as u32).to_be_bytes()).await?;
                    send.write_all(&body).await?;
                    let _ = send.finish();
                    anyhow::Ok(())
                };
                if let Err(e) = hello.await {
                    tracing::debug!("hello: {e:#}");
                }
            });
        }
        // Installed apps know their network from the STUN probe: tell the other device.
        if let Some(n) = net {
            let ctx = ctx.clone();
            platform::spawn(async move { send_net_info(&ctx, &n).await });
        }
        // Path watcher: record the route in use, and when the upgrade happened.
        {
            let ctx = ctx.clone();
            platform::spawn(async move { watch_paths(ctx).await });
        }
        // The joiner drives the WebRTC upgrade, and retries it.
        if paired.role == "join" && opts.webrtc {
            let ctx = ctx.clone();
            platform::spawn(async move { webrtc_driver(ctx).await });
        } else if !opts.webrtc {
            ctx.report.lock().unwrap().set("webrtc", RouteState::Skipped, Some("disabled".into()), None);
        }
        // Report once things have settled, then again when the state changes.
        {
            let ctx = ctx.clone();
            platform::spawn(async move { report_loop(ctx).await });
        }

        // The host keeps listening: if the same peer connects again (its page reloaded, its
        // app restarted, its network changed under it), the new connection takes over now
        // instead of waiting for the old one to time out.
        let newer = Arc::new(Mutex::new(None));
        if paired.role == "host" {
            let (endpoint, conn, newer) = (endpoint.clone(), conn.clone(), newer.clone());
            platform::spawn(async move { watch_newer(endpoint, paired.peer, conn, newer).await });
        }

        Session {
            endpoint,
            conn,
            peer: paired.peer,
            room_url,
            role: paired.role,
            saved: resumed,
            record,
            peer_device: ctx.peer_device.clone(),
            report: ctx.report.clone(),
            app_streams: tokio::sync::Mutex::new(app_rx),
            proto_streams: tokio::sync::Mutex::new(proto_rx),
            events: tokio::sync::Mutex::new(ev_rx),
            ctx,
            setup,
            newer,
        }
    }

    /// Once this session has ended: the newer connection the same peer opened, as a
    /// session on the same endpoint, if that is why it ended. Then don't close the
    /// endpoint; the new session uses it. Host side only; None otherwise.
    pub fn take_newer(&self) -> Option<Session> {
        let conn = self.newer.lock().unwrap().take()?;
        let mut s = Self::start(self.setup.clone(), conn, Instant::now(), true);
        s.saved = self.saved;
        Some(s)
    }

    /// Whether a newer connection from the same peer replaced this session.
    pub fn replaced(&self) -> bool {
        self.newer.lock().unwrap().is_some()
    }

    /// Set which protocols the other device may open here (saved with the record).
    pub fn set_grants(&mut self, grants: Option<Vec<String>>) {
        self.record.grants = grants.clone();
        self.setup.record.grants = grants;
    }

    /// Mark the session as paired through a security key (see [`PairRecord::key_device`]).
    pub fn set_key_device(&mut self, dev: Option<String>) {
        self.record.key_device = dev.clone();
        self.setup.record.key_device = dev;
    }

    /// The pairing to save, so the two devices can reconnect later without a code.
    pub fn pair_record(&self) -> PairRecord {
        let mut r = self.record.clone();
        if let Some(d) = self.peer_device.lock().unwrap().clone() {
            r.peer_device = Some(d);
        }
        // Where the session is now; the page saves this as it changes, so a saved pairing
        // shows how the last session ended up.
        let rep = self.report.lock().unwrap();
        r.last_route = Some(if rep.selected == "none" { rep.started_on.clone() } else { rep.selected.clone() });
        r.last_state = Some(rep.state.as_str().to_string());
        r
    }

    /// Open an application stream to the peer.
    pub async fn open(&self) -> Result<(SendStream, RecvStream)> {
        let (mut s, r) = self.conn.open_bi().await?;
        s.write_all(&[STREAM_APP]).await?;
        Ok((s, r))
    }

    /// Accept the next application stream from the peer.
    pub async fn accept(&self) -> Option<(SendStream, RecvStream)> {
        self.app_streams.lock().await.recv().await
    }

    /// Open a stream for a named protocol, e.g. `"rb/view/1"`. The other side gets it from
    /// [`Session::accept_proto`] (or a [`crate::Node`] handler for that name).
    pub async fn open_proto(&self, proto: &str) -> Result<(SendStream, RecvStream)> {
        let head = proto_head(proto)?;
        let (mut s, r) = self.conn.open_bi().await?;
        s.write_all(&[STREAM_PROTO]).await?;
        s.write_all(&head).await?;
        Ok((s, r))
    }

    /// Accept the next named-protocol stream from the peer, with its protocol name.
    pub async fn accept_proto(&self) -> Option<(String, SendStream, RecvStream)> {
        self.proto_streams.lock().await.recv().await
    }

    /// Send an unreliable datagram for a named protocol: it may be lost or reordered, and
    /// is never retransmitted, so a late video frame never holds up the next one.
    pub fn send_datagram(&self, proto: &str, data: &[u8]) -> Result<()> {
        let mut b = proto_head(proto)?;
        b.extend_from_slice(data);
        if let Some(max) = self.conn.max_datagram_size()
            && b.len() > max
        {
            bail!("datagram of {} bytes is over the path's limit of {max}", b.len());
        }
        self.conn.send_datagram(bytes::Bytes::from(b)).map_err(|e| anyhow!("sending a datagram: {e}"))
    }

    /// The largest payload [`Session::send_datagram`] takes for `proto` on the current
    /// path, or None if the peer doesn't accept datagrams.
    pub fn max_datagram(&self, proto: &str) -> Option<usize> {
        self.conn.max_datagram_size().map(|m| m.saturating_sub(1 + proto.len()))
    }

    /// The next datagram from the peer, with its protocol name; None once the connection
    /// has closed. Malformed datagrams are skipped.
    pub async fn read_datagram(&self) -> Option<(String, bytes::Bytes)> {
        loop {
            let d = self.conn.read_datagram().await.ok()?;
            let n = *d.first()? as usize;
            if n == 0 || n > MAX_PROTO_NAME || d.len() < 1 + n {
                continue;
            }
            let Ok(name) = std::str::from_utf8(&d[1..1 + n]) else { continue };
            return Some((name.to_string(), d.slice(1 + n..)));
        }
    }

    /// Next human-readable event (connected, upgraded, path changes, the report).
    pub async fn next_event(&self) -> Option<String> {
        self.events.lock().await.recv().await
    }

    pub fn report(&self) -> ConnectionReport {
        self.report.lock().unwrap().clone()
    }

    /// The WebRTC pair carrying the session, with each end's candidate type, protocol,
    /// address and port (and the TURN transport for a relay candidate). For this device's
    /// own page; not part of the report the Worker gets.
    pub fn path_detail(&self) -> Option<serde_json::Value> {
        self.ctx.path.lock().unwrap().clone()
    }

    /// The steps this session took (relay, ICE servers, STUN, TURN, offer and answer, the
    /// checks each way, path changes), oldest first. Addresses included: this device only.
    pub fn timeline(&self) -> Vec<Step> {
        self.ctx.timeline.lock().unwrap().clone()
    }

    /// This device's network, as found by the STUN probe (installed apps) or given by the
    /// page ([`Session::share_network`]).
    pub fn network(&self) -> Option<NetInfo> {
        self.ctx.net.lock().unwrap().clone()
    }

    /// The other device's network, as it said over the session.
    pub fn peer_network(&self) -> Option<NetInfo> {
        self.ctx.peer_net.lock().unwrap().clone()
    }

    /// Keep this device's network (a browser's page finds it with WebRTC) and send it to
    /// the other device for its connection views.
    pub async fn share_network(&self, info: NetInfo) {
        let info = info.sanitized();
        *self.ctx.net.lock().unwrap() = Some(info.clone());
        send_net_info(&self.ctx, &info).await;
    }

    /// Every candidate of the latest WebRTC attempt, each side's, with addresses.
    pub fn candidates(&self) -> serde_json::Value {
        let Some((l, r)) = self.ctx.sdps.lock().unwrap().clone() else {
            return serde_json::Value::Null;
        };
        serde_json::json!({ "local": crate::netinfo::candidates(&l), "remote": crate::netinfo::candidates(&r) })
    }

    /// The latest attempt's candidate pairs with the checks each way and each end's address.
    pub fn pairs_detail(&self) -> serde_json::Value {
        let pairs = self.ctx.pairs.lock().unwrap();
        pairs
            .iter()
            .map(|p| {
                let mut v = serde_json::to_value(p).unwrap_or_default();
                v["local_addr"] = p.local_addr.clone().into();
                v["remote_addr"] = p.remote_addr.clone().into();
                v
            })
            .collect()
    }

    /// Installed apps: this device's public address candidates for hole punching (from
    /// Cloudflare's STUN server and from what the Worker saw). Null in a browser.
    pub fn public_addrs(&self) -> serde_json::Value {
        self.ctx.public.lock().unwrap().clone()
    }

    /// The other device's addresses that iroh knows (direct UDP candidates, the relay and
    /// WebRTC), for this device's own page and status.
    pub async fn peer_addrs(&self) -> Vec<String> {
        let Some(info) = self.endpoint.remote_info(self.peer).await else { return vec![] };
        info.addrs()
            .filter_map(|a| match a.addr() {
                TransportAddr::Ip(ip) => Some(ip.to_string()),
                _ => None,
            })
            .collect()
    }

    /// The STUN and TURN servers the Worker hands this session (fresh TURN credentials),
    /// and which TURN service they are from. For checking each TURN transport by hand.
    pub async fn ice_servers(&self) -> Result<(Vec<IceServer>, String)> {
        fetch_ice(&self.ctx).await
    }

    /// Where the session is in its connection state machine.
    pub fn state(&self) -> ConnState {
        if self.ctx.closed() {
            return ConnState::Closed;
        }
        self.report.lock().unwrap().state
    }

    /// Try the direct route again now, e.g. after the app came back to the foreground or
    /// the network changed. Does nothing while a direct path is up or being tried.
    pub async fn retry_direct(&self) {
        let st = self.state();
        if !matches!(st, ConnState::Relay | ConnState::RelayOnly) || !self.ctx.opts.webrtc {
            return;
        }
        if self.role == "join" {
            self.ctx.retry.notify_one();
        } else {
            // Only the joiner offers; ask it to.
            let ask = async {
                let (mut send, _recv) = self.conn.open_bi().await?;
                send.write_all(&[STREAM_SIGNAL]).await?;
                send.write_all(&signal::encode(&SignalMsg::Retry)).await?;
                let _ = send.finish();
                anyhow::Ok(())
            };
            if let Err(e) = ask.await {
                self.ctx.event(format!("couldn't ask the peer to retry WebRTC: {e:#}"));
            }
        }
    }

    /// End the session.
    pub async fn close(&self) {
        self.ctx.transition(ConnState::Closed, Some("closed here".to_string()));
        self.conn.close(0u32.into(), b"bye");
        self.endpoint.close().await;
    }

    /// The route carrying the session right now, and its RTT.
    pub fn current_route(&self) -> (String, Option<Duration>) {
        for p in self.conn.paths().iter() {
            if p.is_selected() {
                return (route_of(&p.remote_addr()), Some(p.rtt()));
            }
        }
        ("none".into(), None)
    }
}

/// How long a new stream may take to say what it is for.
const STREAM_HEADER_WAIT: Duration = Duration::from_secs(10);

async fn read_hello(ctx: &Ctx, send: SendStream, mut recv: RecvStream) {
    let mut len = [0u8; 4];
    if recv.read_exact(&mut len).await.is_err() {
        return;
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > 1024 {
        return;
    }
    let mut buf = vec![0u8; n];
    if recv.read_exact(&mut buf).await.is_err() {
        return;
    }
    if let Ok(h) = serde_json::from_slice::<signal::Hello>(&buf) {
        let d = crate::device::clean(&h.device);
        if !d.is_empty() {
            ctx.event(format!("the other device is {d}"));
            *ctx.peer_device.lock().unwrap() = Some(d);
        }
    }
    drop(send);
}

/// The other device's network, as it found out (see [`crate::netinfo`]).
async fn read_net_info(ctx: &Ctx, send: SendStream, mut recv: RecvStream) {
    let mut len = [0u8; 4];
    if recv.read_exact(&mut len).await.is_err() {
        return;
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > 4096 {
        return;
    }
    let mut buf = vec![0u8; n];
    if recv.read_exact(&mut buf).await.is_err() {
        return;
    }
    if let Ok(info) = serde_json::from_slice::<NetInfo>(&buf) {
        let info = info.sanitized();
        ctx.step("peer", "this", format!("its network: NAT {}", info.nat), "e2e");
        ctx.event(format!("the other device's network: NAT {}", info.nat));
        *ctx.peer_net.lock().unwrap() = Some(info);
    }
    drop(send);
}

/// A protocol name as it goes on the wire: one length byte, then the name.
fn proto_head(proto: &str) -> Result<Vec<u8>> {
    if proto.is_empty() || proto.len() > MAX_PROTO_NAME {
        bail!("a protocol name is 1 to {MAX_PROTO_NAME} bytes");
    }
    let mut b = Vec::with_capacity(1 + proto.len());
    b.push(proto.len() as u8);
    b.extend_from_slice(proto.as_bytes());
    Ok(b)
}

async fn read_proto_name(recv: &mut RecvStream) -> Option<String> {
    let mut n = [0u8; 1];
    recv.read_exact(&mut n).await.ok()?;
    let n = n[0] as usize;
    if n == 0 || n > MAX_PROTO_NAME {
        return None;
    }
    let mut b = vec![0u8; n];
    recv.read_exact(&mut b).await.ok()?;
    String::from_utf8(b).ok()
}

async fn watch_paths(ctx: Ctx) {
    let mut last = String::new();
    loop {
        if ctx.closed() {
            ctx.transition(ConnState::Closed, Some("connection closed".to_string()));
            break;
        }
        let mut sel = None;
        for p in ctx.conn.paths().iter() {
            if p.is_selected() {
                sel = Some((route_of(&p.remote_addr()), Some(p.rtt())));
            }
        }
        if let Some((route, rtt)) = sel {
            if route != last {
                let ms = ctx.started.elapsed().as_secs_f64() * 1000.0;
                let rtt_ms = rtt.map(|r| r.as_secs_f64() * 1000.0);
                ctx.event(format!("session now on {route} (rtt {:.1} ms) at t+{ms:.0} ms", rtt_ms.unwrap_or(0.0)));
                ctx.step("this", "this", format!("session now on {route} · rtt {:.0} ms", rtt_ms.unwrap_or(0.0)), "ok");
                let via_turn = {
                    let mut r = ctx.report.lock().unwrap();
                    if !last.is_empty() {
                        let prev = last.clone();
                        if let Some(e) = r.routes.iter_mut().find(|x| x.route == prev) {
                            e.state = RouteState::Ok;
                        }
                    }
                    if !route.starts_with("relay-") && r.upgrade_ms.is_none() {
                        r.upgrade_ms = Some(ms);
                    }
                    r.selected = route.clone();
                    let detail = r.routes.iter().find(|x| x.route == route).and_then(|x| x.reason.clone());
                    r.set(&route, RouteState::Selected, detail, rtt_ms);
                    r.routes.iter().any(|x| x.route == "webrtc-turn" && x.state == RouteState::Ok)
                        && !r.routes.iter().any(|x| x.route == "webrtc-direct" && x.state == RouteState::Ok)
                };
                if route.starts_with("relay-") {
                    if !last.is_empty() && !last.starts_with("relay-") {
                        // A direct path carried the session and went away: back to the
                        // relay, and try again.
                        ctx.transition(ConnState::RelayOnly, format!("{last} lost"));
                        if ctx.report.lock().unwrap().routes.iter().any(|x| x.route == last) {
                            ctx.report.lock().unwrap().set(&last, RouteState::Failed, Some("path lost".into()), None);
                        }
                        ctx.retry.notify_one();
                    }
                } else if route == "webrtc" && via_turn {
                    ctx.transition(ConnState::Turn, Some("WebRTC through TURN".to_string()));
                } else {
                    ctx.transition(ConnState::Direct, Some(route.clone()));
                }
                last = route;
            }
        }
        platform::sleep(Duration::from_millis(100)).await;
    }
}

/// Send the connection report once things have settled, then again after each state
/// change, a few times at most. Rows still pending when a report goes out say so in the
/// copy sent; the live report keeps them pending.
async fn report_loop(ctx: Ctx) {
    let settle = ctx.opts.webrtc_timeout + Duration::from_secs(3);
    platform::sleep(settle).await;
    let mut sent = 0;
    loop {
        let r = {
            let mut g = ctx.report.lock().unwrap().clone();
            for x in g.routes.iter_mut().filter(|x| x.state == RouteState::Pending) {
                x.reason.get_or_insert("still trying".into());
            }
            g
        };
        if sent == 0 {
            ctx.event(r.pretty());
        }
        let url = format!("{}report", ctx.room_url);
        // The same switch as error reports: HP2P_NO_REPORTS, `hp2p up --no-reports`, or the
        // page's ?noreports.
        if crate::errors::enabled()
            && let Err(e) = platform::http_post_json(&url, &serde_json::to_value(&r).unwrap()).await
        {
            ctx.event(format!("couldn't send the connection report: {e:#}"));
        }
        sent += 1;
        if sent >= MAX_REPORTS || r.state == ConnState::Closed {
            break;
        }
        ctx.changed.notified().await;
        // Let a burst of changes settle into one report.
        platform::sleep(Duration::from_secs(4)).await;
    }
}

/// The joiner's WebRTC loop: offer, and if it fails or the path is later lost, offer
/// again with backoff. After the backoff runs out it waits for a nudge (retry_direct, or a
/// Retry message from the other side).
async fn webrtc_driver(ctx: Ctx) {
    let mut failures = 0usize;
    let mut quick_losses = 0usize;
    loop {
        if ctx.closed() {
            break;
        }
        let attempt = {
            let mut r = ctx.report.lock().unwrap();
            r.webrtc_attempts += 1;
            let n = r.webrtc_attempts;
            if n > 1 {
                r.set("webrtc", RouteState::Pending, Some(format!("attempt {n}")), None);
            }
            n
        };
        ctx.transition(ConnState::Upgrading, format!("WebRTC attempt {attempt}"));
        match offer_webrtc(&ctx, false).await {
            Ok(Offered::Open) => {
                failures = 0;
                let opened = Instant::now();
                let mut probes = 0usize;
                let mut last_probe: Option<Instant> = None;
                // Running. watch_paths nudges us if the path is lost; a nudge while the
                // direct path still carries the session is ignored. While TURN carries it,
                // a nudge or the schedule tries a direct-only connection again.
                let mut quiet = Duration::ZERO;
                loop {
                    const TICK: Duration = Duration::from_secs(1);
                    let wait = std::pin::pin!(platform::sleep(TICK));
                    let nudge = std::pin::pin!(ctx.retry.notified());
                    let nudged = matches!(futures::future::select(nudge, wait).await, futures::future::Either::Left(_));
                    if ctx.closed() {
                        return;
                    }
                    let state = ctx.report.lock().unwrap().state;
                    match state {
                        ConnState::Turn => {
                            let due = match DIRECT_PROBES.get(probes) {
                                Some(s) => opened.elapsed() >= Duration::from_secs(*s),
                                None => last_probe.is_none_or(|t: Instant| t.elapsed() >= WEBRTC_RETRY_EVERY),
                            };
                            if nudged || due {
                                probes += 1;
                                direct_probe(&ctx).await;
                                last_probe = Some(Instant::now());
                            }
                            continue;
                        }
                        ConnState::Direct => continue,
                        ConnState::Upgrading if !nudged => {
                            quiet += TICK;
                            if quiet < Duration::from_secs(10) {
                                continue;
                            }
                        }
                        _ if nudged => break,
                        _ => continue,
                    }
                    // Channel open for 10 s but the session never moved onto it: a failed
                    // attempt, so the backoff and the slow retry after it still apply.
                    ctx.transition(ConnState::RelayOnly, "data channel open but QUIC stayed on the relay".to_string());
                    break;
                }
                // The connection whose path was lost is let go (and its TURN allocation).
                let old = ctx.rtc.lock().unwrap().take();
                if let Some(old) = old {
                    old.close();
                }
                // Give a dying data channel a moment to finish closing.
                platform::sleep(Duration::from_secs(1)).await;
                // Offer again at once, unless paths keep being lost soon after they open
                // (or are never used): then it counts as a failure, so a flapping link
                // backs off instead of re-offering through the relay every few seconds.
                if opened.elapsed() >= LOST_SOON {
                    quick_losses = 0;
                } else {
                    quick_losses += 1;
                }
                if quick_losses < 2 {
                    continue;
                }
            }
            Ok(Offered::PeerCant(why)) => {
                ctx.transition(ConnState::RelayOnly, format!("peer can't do WebRTC: {why}"));
                break;
            }
            Ok(Offered::Failed(why)) => {
                ctx.transition(ConnState::RelayOnly, why);
            }
            Err(e) => {
                ctx.event(format!("webrtc: {e:#}"));
                ctx.transition(ConnState::RelayOnly, format!("{e:#}"));
            }
        }
        failures += 1;
        match WEBRTC_BACKOFF.get(failures - 1) {
            Some(secs) => {
                ctx.event(format!("trying WebRTC again in {secs} s"));
                let wait = std::pin::pin!(platform::sleep(Duration::from_secs(*secs)));
                let nudge = std::pin::pin!(ctx.retry.notified());
                let _ = futures::future::select(wait, nudge).await;
            }
            None => {
                ctx.event(format!(
                    "trying WebRTC again in {} s, or sooner if the network changes",
                    WEBRTC_RETRY_EVERY.as_secs()
                ));
                let wait = std::pin::pin!(platform::sleep(WEBRTC_RETRY_EVERY));
                let nudge = std::pin::pin!(ctx.retry.notified());
                if let futures::future::Either::Left(_) = futures::future::select(nudge, wait).await {
                    failures = 0;
                }
            }
        }
    }
}

/// Installed apps: hands iroh this device's public address candidates, from the STUN
/// probe and from the address the Worker sees, and keeps them for the status output. The
/// addresses stay on this device: they go to the paired app (through iroh, end to end
/// encrypted) and nowhere else, and never into the report or the event log.
#[cfg(not(target_family = "wasm"))]
async fn public_lookup(
    opts: &Options,
    endpoint: &Endpoint,
    probe: crate::stun::Probe,
    proxied: bool,
    public: Arc<Mutex<serde_json::Value>>,
) {
    let port = endpoint
        .bound_sockets()
        .iter()
        .find(|a| a.is_ipv4())
        .map(|a| a.port())
        .unwrap_or(probe.local_port);
    let stun = probe.mapped.filter(|_| port == probe.local_port);
    if let Some(m) = stun {
        endpoint.add_external_addr(m.into()).await;
        tracing::info!("public address from STUN: {m}");
    }
    *public.lock().unwrap() = serde_json::json!({
        "local_port": port,
        "stun": stun.map(|m| m.to_string()),
        "stun_error": probe.error,
        "worker_seen": null,
        "worker_note": "looking it up",
    });
    // The address the Worker sees, paired with iroh's own UDP port: right for routers
    // that keep the port (no STUN needed), and a second try when STUN was blocked. Not
    // through a proxy, where the Worker sees the proxy's address.
    let url = format!("{}/whoami", opts.base());
    let endpoint = endpoint.clone();
    platform::spawn(async move {
        let (seen, note) = if proxied {
            (None, "skipped: traffic goes through a proxy".to_string())
        } else {
            match platform::http_get_json(&url).await {
                Ok(v) => match v["ip"].as_str().and_then(|ip| ip.parse::<std::net::IpAddr>().ok()) {
                    Some(std::net::IpAddr::V4(ip)) => {
                        let cand = std::net::SocketAddrV4::new(ip, port);
                        if stun != Some(cand) {
                            endpoint.add_external_addr(cand.into()).await;
                        }
                        (Some(cand.to_string()), if stun == Some(cand) { "same as STUN".into() } else { "added".into() })
                    }
                    Some(std::net::IpAddr::V6(_)) => (None, "the Worker saw IPv6, which iroh already offers".into()),
                    None => (None, "no address in the answer".into()),
                },
                Err(e) => (None, format!("couldn't ask the Worker: {e:#}")),
            }
        };
        let mut p = public.lock().unwrap();
        p["worker_seen"] = seen.into();
        p["worker_note"] = note.into();
    });
}

/// Send this device's network to the other device (stream tag [`STREAM_NETINFO`]).
async fn send_net_info(ctx: &Ctx, info: &NetInfo) {
    let send = async {
        let (mut send, _recv) = ctx.conn.open_bi().await?;
        let body = serde_json::to_vec(info)?;
        send.write_all(&[STREAM_NETINFO]).await?;
        send.write_all(&(body.len() as u32).to_be_bytes()).await?;
        send.write_all(&body).await?;
        let _ = send.finish();
        anyhow::Ok(())
    };
    match send.await {
        Ok(()) => ctx.step("this", "peer", format!("this network: NAT {}", info.nat), "e2e"),
        Err(e) => tracing::debug!("net info: {e:#}"),
    }
}

/// How long fetched ICE servers are reused. The Worker asks for TURN credentials that last
/// an hour.
const ICE_FRESH: Duration = Duration::from_secs(30 * 60);

async fn fetch_ice(ctx: &Ctx) -> Result<(Vec<IceServer>, String)> {
    if let Some((at, servers, turn)) = ctx.ice.lock().unwrap().clone()
        && at.elapsed() < ICE_FRESH
    {
        return Ok((servers, turn));
    }
    let got = fetch_ice_now(ctx).await?;
    // Not kept when the Worker couldn't get TURN credentials ("error-NNN"): the next try
    // asks again rather than going without TURN for half an hour.
    if !got.1.starts_with("error") {
        *ctx.ice.lock().unwrap() = Some((Instant::now(), got.0.clone(), got.1.clone()));
    }
    Ok(got)
}

async fn fetch_ice_now(ctx: &Ctx) -> Result<(Vec<IceServer>, String)> {
    let ts = (web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH)?.as_secs()).to_string();
    let msg = format!("hp2p-ice:{}:{ts}", ctx.room_url);
    let sig = ctx.sk.sign(msg.as_bytes());
    let url = format!(
        "{}ice?id={}&ts={ts}&sig={}",
        ctx.room_url,
        hex::encode(ctx.sk.public().as_bytes()),
        hex::encode(sig.to_bytes())
    );
    ctx.step("this", "worker", "GET /ice · STUN and TURN servers", "relay");
    let v = match platform::http_get_json(&url).await {
        Ok(v) => v,
        Err(e) => {
            ctx.step("worker", "this", "no ICE servers: the request failed", "blocked");
            return Err(e);
        }
    };
    let servers: Vec<IceServer> = serde_json::from_value(v["iceServers"].clone())?;
    let turn = v["turn"].as_str().unwrap_or("none").to_string();
    let n = servers.iter().map(|s| s.urls.len()).sum::<usize>();
    ctx.step(
        "worker",
        "this",
        format!("{n} server URLs · TURN: {turn}"),
        if turn.starts_with("error") { "blocked" } else { "relay" },
    );
    Ok((servers, turn))
}

async fn ice_or_default(ctx: &Ctx) -> (Vec<IceServer>, String) {
    match fetch_ice(ctx).await {
        Ok(x) => x,
        Err(e) => {
            ctx.event(format!("couldn't get ICE servers, trying with host candidates only: {e:#}"));
            (vec![], "unavailable".into())
        }
    }
}

/// The ICE servers for a direct-only try: STUN, no TURN.
fn direct_ice(ice: &[IceServer]) -> Vec<IceServer> {
    ice.iter()
        .filter_map(|s| {
            let urls: Vec<String> = s.urls.iter().filter(|u| u.starts_with("stun:")).cloned().collect();
            (!urls.is_empty()).then(|| IceServer { urls, username: None, credential: None })
        })
        .collect()
}

/// While TURN carries the session: try once more for a direct pair, with TURN left out on
/// both sides. If it opens, the new channel takes over the session from the TURN one.
async fn direct_probe(ctx: &Ctx) -> bool {
    let n = {
        let mut r = ctx.report.lock().unwrap();
        r.direct_probes += 1;
        r.direct_probes
    };
    ctx.event(format!("trying for a direct pair again while TURN carries the session (retry {n})"));
    match offer_webrtc(ctx, true).await {
        Ok(Offered::Open) => true,
        Ok(Offered::Failed(why)) | Ok(Offered::PeerCant(why)) => {
            ctx.event(format!("direct retry {n}: {why}; staying on TURN"));
            false
        }
        Err(e) => {
            ctx.event(format!("direct retry {n}: {e:#}; staying on TURN"));
            false
        }
    }
}

/// Candidate kinds in an SDP, e.g. "host-mdns/udp", deduplicated.
fn kinds(sdp: &str) -> Vec<String> {
    let mut k: Vec<String> = signal::candidate_types(sdp).iter().map(|(t, p)| format!("{t}/{p}")).collect();
    k.sort();
    k.dedup();
    k
}

/// Put the candidate-pair table and the direct verdict in the report.
fn note_pairs(ctx: &Ctx, pairs: Vec<PairStat>, local_sdp: &str, remote_sdp: &str) {
    *ctx.sdps.lock().unwrap() = Some((local_sdp.to_string(), remote_sdp.to_string()));
    if pairs.is_empty() {
        return;
    }
    note_checks(ctx, &pairs);
    *ctx.pairs.lock().unwrap() = pairs.clone();
    let (verdict, notes) =
        crate::report::diagnose_direct(&pairs, &kinds(remote_sdp), signal::same_public_ip(local_sdp, remote_sdp));
    let changed = {
        let mut r = ctx.report.lock().unwrap();
        let changed = r.direct_verdict.as_deref() != Some(verdict.as_str()) || r.direct_notes != notes;
        r.pairs = pairs;
        r.direct_verdict = Some(verdict.clone());
        r.direct_notes = notes.clone();
        changed
    };
    if changed {
        let notes = notes.iter().map(|n| format!("; {n}")).collect::<String>();
        ctx.event(format!("direct: {verdict}{notes}"));
        ctx.changed.notify_one();
    }
}

/// Sequence steps for what ICE gathered on this side: the address STUN saw, the TURN
/// relay addresses, or that neither answered.
fn note_gather(ctx: &Ctx, ice: &[IceServer], local_sdp: &str, tag: &str) {
    let cands = crate::netinfo::candidates(local_sdp);
    let stun = ice.iter().any(|s| s.urls.iter().any(|u| u.starts_with("stun:")));
    let turn = ice.iter().any(|s| s.urls.iter().any(|u| u.starts_with("turn:") || u.starts_with("turns:")));
    if stun {
        ctx.step("this", "stun", format!("{tag}binding request · UDP"), "stun");
        let srflx: Vec<String> =
            cands.iter().filter(|c| c.kind == "srflx").map(|c| format!("{}:{}", c.address, c.port)).collect();
        if srflx.is_empty() {
            ctx.step("stun", "this", "no answer: UDP to STUN blocked", "blocked");
        } else {
            ctx.step("stun", "this", format!("you are {}", srflx.join(", ")), "stun");
        }
    }
    if turn {
        ctx.step("this", "turn", format!("{tag}allocate a relay address"), "turn");
        let relays: Vec<String> =
            cands.iter().filter(|c| c.kind == "relay").map(|c| format!("{}:{}", c.address, c.port)).collect();
        if relays.is_empty() {
            ctx.step("turn", "this", "no relay address: TURN unreachable from here", "blocked");
        } else {
            ctx.step("turn", "this", format!("relay {}", relays.join(", ")), "turn");
        }
    }
}

/// Sequence steps for the connectivity checks: direct pairs each way, and through TURN.
fn note_checks(ctx: &Ctx, pairs: &[PairStat]) {
    let direct: Vec<&PairStat> = pairs.iter().filter(|p| p.is_direct()).collect();
    let (sent, answered, received) =
        direct.iter().fold((0, 0, 0), |a, p| (a.0 + p.sent, a.1 + p.answered, a.2 + p.received));
    let to = direct
        .iter()
        .filter(|p| p.remote.starts_with("srflx") || p.remote.starts_with("prflx"))
        .find_map(|p| p.remote_addr.clone())
        .map(|a| format!(" to {a}"))
        .unwrap_or_default();
    if let Some(ok) = direct.iter().find(|p| p.state == "succeeded") {
        let rtt = ok.rtt_ms.map(|r| format!(" · rtt {r:.0} ms")).unwrap_or_default();
        ctx.step("this", "peer", format!("direct checks{to} answered ({} ⇄ {}){rtt}", ok.local, ok.remote), "ok");
    } else if !direct.is_empty() {
        let k = if answered == 0 { "blocked" } else { "ok" };
        ctx.step("this", "peer", format!("direct checks{to} · {sent} sent, {answered} answered"), k);
        let k = if received == 0 { "blocked" } else { "ok" };
        ctx.step("peer", "this", format!("their direct checks · {received} reached us"), k);
    }
    if let Some(t) = pairs.iter().find(|p| !p.is_direct() && p.state == "succeeded") {
        ctx.step("this", "turn", "checks through TURN", "turn");
        ctx.step("turn", "peer", format!("relayed ({} ⇄ {})", t.local, t.remote), "turn");
        let rtt = t.rtt_ms.map(|r| format!(" · rtt {r:.0} ms")).unwrap_or_default();
        ctx.step("turn", "this", format!("answered{rtt}"), "turn");
    }
}

/// Keep a peer connection whose channel is open alive, and after a few seconds take its
/// candidate pairs again: checks still under way at open time have settled by then.
fn keep_open(ctx: &Ctx, pc: RtcPeer, local_sdp: String, remote_sdp: String) {
    let ctx = ctx.clone();
    // Kept open while it carries the session; the one before it, if any, is let go now
    // (this one's channel is already linked in its place).
    let pc = Arc::new(pc);
    let old = ctx.rtc.lock().unwrap().replace(pc.clone());
    if let Some(old) = old {
        old.close();
    }
    platform::spawn(async move {
        note_path(&ctx, &pc).await;
        platform::sleep(Duration::from_secs(5)).await;
        let pairs = pc.pair_stats().await;
        note_pairs(&ctx, pairs, &local_sdp, &remote_sdp);
        note_path(&ctx, &pc).await;
    });
}

/// Keep the pair in use (with addresses, for this page only) and, when it goes through
/// TURN, the transport to the TURN server in the report.
async fn note_path(ctx: &Ctx, pc: &RtcPeer) {
    let Some(p) = pc.path_detail().await else { return };
    let turn = ["local", "remote"].iter().find_map(|k| {
        let c = &p[*k];
        (c["type"] == "relay").then(|| c["relay_protocol"].as_str().unwrap_or("?").to_string())
    });
    // The remote end's relay transport isn't visible here; only ours is.
    let turn = if p["local"]["type"] == "relay" { turn } else if turn.is_some() { Some("other side".into()) } else { None };
    ctx.report.lock().unwrap().turn_transport = turn;
    *ctx.path.lock().unwrap() = Some(p);
}

enum Offered {
    /// The data channel is open and iroh has the path.
    Open,
    /// This attempt failed, for the reason given.
    Failed(String),
    /// The other side can't do WebRTC at all.
    PeerCant(String),
}

async fn offer_webrtc(ctx: &Ctx, direct_only: bool) -> Result<Offered> {
    let (mut ice, turn) = ice_or_default(ctx).await;
    if direct_only {
        ice = direct_ice(&ice);
    }
    let tag = if direct_only { "direct retry · " } else { "" };
    let mut pc = RtcPeer::new(&ice).await?;
    let offer = match pc.offer().await {
        Ok(o) => o,
        Err(e) => {
            pc.close();
            return Err(e);
        }
    };
    note_gather(ctx, &ice, &offer, tag);
    ctx.step("this", "peer", format!("{tag}WebRTC offer · {} (inside the session)", candidates_n(&offer)), "e2e");
    let exchange = async {
        let (mut send, mut recv) = ctx.conn.open_bi().await?;
        send.write_all(&[STREAM_SIGNAL]).await?;
        send.write_all(&signal::encode(&SignalMsg::Offer { sdp: offer.clone(), direct_only })).await?;
        signal::read(&mut recv).await
    };
    let answer = match exchange.await {
        Ok(SignalMsg::Answer { sdp }) => {
            ctx.step("peer", "this", format!("{tag}answer · {}", candidates_n(&sdp)), "e2e");
            sdp
        }
        Ok(SignalMsg::Unavailable { reason }) => {
            pc.close();
            ctx.step("peer", "this", format!("can't do WebRTC: {reason}"), "blocked");
            if !direct_only {
                note_webrtc(ctx, &ice, &turn, &offer, "", Err(anyhow!("peer: {reason}")), None, false);
            }
            return Ok(Offered::PeerCant(reason));
        }
        Ok(_) => {
            pc.close();
            bail!("unexpected signal message");
        }
        Err(e) => {
            pc.close();
            return Err(e);
        }
    };
    if let Err(e) = pc.accept_answer(answer.clone()).await {
        pc.close();
        return Err(e);
    }
    let wait = if direct_only { DIRECT_PROBE_TIMEOUT.min(ctx.opts.webrtc_timeout) } else { ctx.opts.webrtc_timeout };
    let res = pc.run_channel(ctx.transport.clone(), ctx.peer, wait).await;
    let pair = if res.is_ok() { pc.selected_pair().await } else { None };
    let failed = res.as_ref().err().map(|e| format!("{e:#}"));
    note_webrtc(ctx, &ice, &turn, &offer, &answer, res, pair, direct_only);
    note_pairs(ctx, pc.pair_stats().await, &offer, &answer);
    if let Some(why) = failed {
        ctx.step("this", "this", format!("{tag}{why}"), "blocked");
        pc.close();
        return Ok(Offered::Failed(why));
    }
    ctx.step("this", "peer", format!("{tag}data channel open · QUIC adds the path, streams carry on"), "e2e");
    if direct_only {
        ctx.transition(ConnState::Direct, "a direct pair worked on a retry; TURN let go".to_string());
    }
    // Tell iroh about the new path; QUIC multipath validates and moves over to it.
    let added = ctx
        .endpoint
        .add_remote_addrs(EndpointAddr::from_parts(ctx.peer, [webrtc_transport_addr(ctx.peer)]))
        .await;
    ctx.event(format!("webrtc data channel open; path added: {added}"));
    keep_open(ctx, pc, offer, answer);
    Ok(Offered::Open)
}

async fn answer_webrtc(ctx: &Ctx, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let (offer, direct_only) = match signal::read(&mut recv).await? {
        SignalMsg::Offer { sdp, direct_only } => (sdp, direct_only),
        SignalMsg::Retry => {
            // The other side asks us (the joiner) to try WebRTC again.
            if ctx.report.lock().unwrap().role == "join" {
                ctx.event("peer asked to retry WebRTC".to_string());
                ctx.retry.notify_one();
            }
            return Ok(());
        }
        _ => bail!("expected an offer"),
    };
    if !ctx.opts.webrtc {
        send.write_all(&signal::encode(&SignalMsg::Unavailable { reason: "disabled".into() })).await?;
        return Ok(());
    }
    // A direct-only retry while TURN carries the session leaves the state alone unless
    // it works.
    let fail_state = |why: String| {
        if !direct_only {
            ctx.transition(ConnState::RelayOnly, why);
        }
    };
    if direct_only {
        let n = {
            let mut r = ctx.report.lock().unwrap();
            r.direct_probes += 1;
            r.direct_probes
        };
        ctx.event(format!("the other device is trying for a direct pair again (retry {n})"));
    } else {
        let attempt = {
            let mut r = ctx.report.lock().unwrap();
            r.webrtc_attempts += 1;
            let n = r.webrtc_attempts;
            r.set("webrtc", RouteState::Pending, Some(format!("attempt {n}")), None);
            n
        };
        ctx.transition(ConnState::Upgrading, format!("WebRTC attempt {attempt}"));
    }
    let (mut ice, turn) = ice_or_default(ctx).await;
    if direct_only {
        ice = direct_ice(&ice);
    }
    let mut pc = match RtcPeer::new(&ice).await {
        Ok(pc) => pc,
        Err(e) => {
            send.write_all(&signal::encode(&SignalMsg::Unavailable { reason: format!("{e}") })).await?;
            fail_state(format!("{e:#}"));
            return Err(e);
        }
    };
    let tag = if direct_only { "direct retry · " } else { "" };
    ctx.step("peer", "this", format!("{tag}WebRTC offer · {}", candidates_n(&offer)), "e2e");
    let answer = match pc.answer(offer.clone()).await {
        Ok(a) => a,
        Err(e) => {
            pc.close();
            fail_state(format!("{e:#}"));
            return Err(e);
        }
    };
    note_gather(ctx, &ice, &answer, tag);
    ctx.step("this", "peer", format!("{tag}answer · {} (inside the session)", candidates_n(&answer)), "e2e");
    send.write_all(&signal::encode(&SignalMsg::Answer { sdp: answer.clone() })).await?;
    let _ = send.finish();
    let wait = if direct_only { DIRECT_PROBE_TIMEOUT.min(ctx.opts.webrtc_timeout) } else { ctx.opts.webrtc_timeout };
    let res = pc.run_channel(ctx.transport.clone(), ctx.peer, wait).await;
    let pair = if res.is_ok() { pc.selected_pair().await } else { None };
    let failed = res.as_ref().err().map(|e| format!("{e:#}"));
    match &failed {
        None => {
            ctx.event("webrtc data channel open");
            ctx.step("this", "peer", format!("{tag}data channel open · QUIC adds the path, streams carry on"), "e2e");
        }
        Some(why) => ctx.step("this", "this", format!("{tag}{why}"), "blocked"),
    }
    note_webrtc(ctx, &ice, &turn, &answer, &offer, res, pair, direct_only);
    note_pairs(ctx, pc.pair_stats().await, &answer, &offer);
    match failed {
        Some(why) => {
            pc.close();
            fail_state(why);
        }
        None => {
            if direct_only {
                ctx.transition(ConnState::Direct, "a direct pair worked on a retry; TURN let go".to_string());
            }
            keep_open(ctx, pc, answer, offer);
        }
    }
    Ok(())
}

/// Turn what ICE gathered and what happened into report rows.
fn note_webrtc(
    ctx: &Ctx,
    ice: &[IceServer],
    turn: &str,
    local_sdp: &str,
    remote_sdp: &str,
    res: Result<()>,
    pair: Option<(String, String)>,
    probe: bool,
) {
    let local = signal::candidate_types(local_sdp);
    if probe {
        // A direct-only retry: only the direct row changes.
        let mut r = ctx.report.lock().unwrap();
        let n = r.direct_probes;
        match res {
            Ok(()) => {
                let detail = pair.map(|(l, rt)| format!("local {l}, remote {rt} candidate, on retry {n}"));
                r.set("webrtc-direct", RouteState::Ok, detail.clone().or(Some(format!("worked on retry {n}"))), None);
                r.set("webrtc", RouteState::Ok, detail, None);
            }
            Err(e) => {
                r.set("webrtc-direct", RouteState::Blocked, Some(format!("retry {n}: {e}; TURN still carries it")), None);
            }
        }
        return;
    }
    let remote = signal::candidate_types(remote_sdp);
    let has = |v: &[(String, String)], t: &str| v.iter().any(|(ty, _)| ty == t);
    let stun_configured = ice.iter().any(|s| s.urls.iter().any(|u| u.starts_with("stun:")));
    let turn_configured = ice.iter().any(|s| s.urls.iter().any(|u| u.starts_with("turn:") || u.starts_with("turns:")));
    let mut r = ctx.report.lock().unwrap();
    let kinds = |v: &[(String, String)]| {
        let mut k: Vec<String> = v.iter().map(|(t, p)| format!("{t}/{p}")).collect();
        k.sort();
        k.dedup();
        k
    };
    r.ice = Some(IceSummary { turn: turn.to_string(), local: kinds(&local), remote: kinds(&remote) });

    // STUN: did we learn our public address?
    if !stun_configured {
        r.set("stun", RouteState::Skipped, Some("no STUN server configured".into()), None);
    } else if has(&local, "srflx") {
        r.set("stun", RouteState::Ok, None, None);
    } else {
        r.set("stun", RouteState::Blocked, Some("no reflexive address: UDP to STUN blocked".into()), None);
    }
    // TURN: did we get a relay candidate?
    if !turn_configured {
        r.set("webrtc-turn", RouteState::Skipped, Some(format!("no TURN credentials ({turn})")), None);
    } else if has(&local, "relay") {
        r.set("webrtc-turn", RouteState::Ok, None, None);
    } else {
        r.set("webrtc-turn", RouteState::Blocked, Some("TURN server unreachable".into()), None);
    }
    match res {
        Ok(()) if pair.is_none() => {
            r.set(
                "webrtc-direct",
                RouteState::Unknown,
                Some("this side can't see whether a direct pair or TURN carried it".into()),
                None,
            );
            r.set("webrtc", RouteState::Ok, None, None);
        }
        Ok(()) => {
            let (lt, rt) = pair.clone().unwrap_or_default();
            let via_turn = lt == "relay" || rt == "relay";
            let detail = pair.as_ref().map(|_| format!("local {lt}, remote {rt} candidate"));
            if via_turn {
                r.set("webrtc-turn", RouteState::Ok, detail.clone(), None);
                r.set(
                    "webrtc-direct",
                    RouteState::Blocked,
                    Some("no direct pair worked; TURN carried it".into()),
                    None,
                );
            } else {
                r.set("webrtc-direct", RouteState::Ok, detail.clone(), None);
            }
            // The route iroh sees is just "webrtc"; this row says which kind.
            r.set("webrtc", RouteState::Ok, detail, None);
        }
        Err(e) => {
            let why = if local.is_empty() {
                "no ICE candidates gathered".to_string()
            } else if remote.is_empty() {
                "peer gathered no ICE candidates".to_string()
            } else if !has(&local, "relay") && !has(&remote, "relay") && !has(&local, "host") && !has(&remote, "host")
            {
                // Same network or not, only hidden (.local) host addresses and public
                // ones: needs mDNS to resolve or the router to loop traffic back.
                format!("{e}; no TURN and no plain local address on either side")
            } else {
                format!("{e}")
            };
            r.set("webrtc", RouteState::Failed, Some(why.clone()), None);
            r.set("webrtc-direct", RouteState::Failed, Some(why), None);
        }
    }
    drop(r);
    ctx.event(format!(
        "webrtc candidates: local [{}], remote [{}]",
        local.iter().map(|(t, p)| format!("{t}/{p}")).collect::<Vec<_>>().join(" "),
        remote.iter().map(|(t, p)| format!("{t}/{p}")).collect::<Vec<_>>().join(" ")
    ));
}

/// The TLS crypto for iroh's QUIC handshake: ring, with the post-quantum hybrid
/// X25519MLKEM768 as the only key exchange. Identities stay Ed25519.
#[allow(deprecated)] // ring has no ML-KEM of its own; noq-proto supplies X25519MLKEM768.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::ring::default_provider;
    // Post-quantum hybrid only: both ends are always hp2p, so a classical fallback would
    // only ever be used by a downgrade, or a build too old to connect safely.
    let kx_groups = vec![noq_proto::crypto::rustls::X25519MLKEM768];
    Arc::new(rustls::crypto::CryptoProvider { kx_groups, ..default_provider() })
}

/// The key exchange group the handshake agreed on, e.g. "X25519MLKEM768" or "X25519".
fn key_exchange(conn: &Connection) -> Option<String> {
    let data = conn.handshake_data()?.downcast::<noq_proto::crypto::rustls::HandshakeData>().ok()?;
    data.negotiated_key_exchange_group.map(|g| format!("{g:?}"))
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;

    #[test]
    fn no_proxy_list() {
        let l = "localhost, 127.0.0.1,.corp.example,internal.example:8443";
        assert!(no_proxy_matches(l, "localhost"));
        assert!(no_proxy_matches(l, "127.0.0.1"));
        assert!(no_proxy_matches(l, "hp2p.corp.example"));
        assert!(no_proxy_matches(l, "corp.example"));
        assert!(no_proxy_matches(l, "internal.example"));
        assert!(!no_proxy_matches(l, "worker.example.org"));
        assert!(!no_proxy_matches(l, "notcorp.example"));
        assert!(no_proxy_matches("*", "anything"));
        assert!(no_proxy_matches("::1", "[::1]"));
        assert!(!no_proxy_matches("", "host"));
    }

    async fn endpoint(sk: SecretKey) -> Endpoint {
        Endpoint::builder(presets::Minimal)
            .crypto_provider(crypto_provider())
            .secret_key(sk)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .unwrap()
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    fn addr_of(e: &Endpoint) -> EndpointAddr {
        let ip = e
            .bound_sockets()
            .into_iter()
            .find(|a| a.is_ipv4())
            .expect("an IPv4 socket");
        EndpointAddr::from_parts(e.id(), [TransportAddr::Ip(ip)])
    }

    /// The paired peer reconnecting (a reloaded page, a restarted app) must not wait for
    /// the old connection to time out: the host takes the new one at once. Anyone else is
    /// still turned away.
    #[tokio::test]
    async fn host_takes_over_when_the_peer_reconnects() {
        let host = endpoint(SecretKey::generate()).await;
        let peer_key = SecretKey::generate();

        // First connection, as when the session started.
        let first_peer = endpoint(peer_key.clone()).await;
        let (old, _first) = tokio::join!(
            async { host.accept().await.unwrap().await.unwrap() },
            async { first_peer.connect(addr_of(&host), ALPN).await.unwrap() },
        );
        let slot = Arc::new(Mutex::new(None));
        let watcher = tokio::spawn(watch_newer(
            host.clone(),
            peer_key.public(),
            old.clone(),
            slot.clone(),
        ));

        // A stranger is refused and changes nothing.
        let stranger = endpoint(SecretKey::generate()).await;
        let c = stranger.connect(addr_of(&host), ALPN).await.unwrap();
        let why = tokio::time::timeout(Duration::from_secs(5), c.closed())
            .await
            .expect("refused");
        assert!(why.to_string().contains("not paired"), "{why}");
        assert!(old.close_reason().is_none());
        assert!(slot.lock().unwrap().is_none());

        // The same peer comes back from a new endpoint (the old one just vanished, sending
        // nothing, as a reloaded page does). The host keeps the new connection and drops
        // the old one right away.
        let second_peer = endpoint(peer_key.clone()).await;
        let fresh = second_peer.connect(addr_of(&host), ALPN).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .expect("took over")
            .unwrap();
        assert!(old.close_reason().is_some(), "the old connection is closed");
        let kept = slot
            .lock()
            .unwrap()
            .take()
            .expect("the new connection is kept");
        assert_eq!(kept.remote_id(), peer_key.public());
        assert!(kept.close_reason().is_none() && fresh.close_reason().is_none());

        // And it carries data.
        let (mut send, mut recv) = fresh.open_bi().await.unwrap();
        send.write_all(b"hi").await.unwrap();
        send.finish().unwrap();
        let (mut hs, mut hr) = kept.accept_bi().await.unwrap();
        assert_eq!(hr.read_to_end(16).await.unwrap(), b"hi");
        hs.write_all(b"ok").await.unwrap();
        hs.finish().unwrap();
        assert_eq!(recv.read_to_end(16).await.unwrap(), b"ok");
    }

    /// The joiner gives up on a host that doesn't answer rather than hanging.
    #[test]
    fn dial_timeout_is_well_inside_the_grace() {
        assert!(DIAL_TIMEOUT < SESSION_GRACE / 2);
    }
}

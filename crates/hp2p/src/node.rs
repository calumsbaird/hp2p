//! The HP2P core: one [`Node`] per device keeps every paired device connected and routes
//! streams and datagrams to the app that handles them, by protocol name.
//!
//! An app (the `hp2p` command, the web page, remote-browser, youros) builds on a Node:
//!
//! ```ignore
//! let node = Node::new(Options::new(worker));
//! let mut views = node.handle("rb/view/1");      // streams the peer opens for this protocol
//! node.add("laptop", saved_record);              // reconnects by itself from now on
//! while let Some(i) = views.recv().await { /* i.peer, i.send, i.recv */ }
//! let (send, recv) = node.open("laptop", "rb/view/1").await?;
//! node.send_datagram("laptop", "rb/video/1", &frame)?;
//! ```
//!
//! Every protocol shares the pairing's one QUIC connection, so all of them ride the same
//! path the moment it upgrades from the Worker relay to a direct one. (iroh's own Router
//! would give each protocol its own connection, and each would need its own WebRTC upgrade.)
//! Saving pairings is the app's job: the Node says when a record changed
//! ([`NodeEvent::Record`]) and the app keeps it wherever it keeps things.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, anyhow};
use bytes::Bytes;
use iroh::endpoint::{RecvStream, SendStream};
use tokio::sync::{broadcast, mpsc};
use web_time::Instant;

use crate::{Options, PairRecord, Session, platform};

/// Streams opened the way builds before named protocols did ([`Session::open`]); the
/// `hp2p` command and the web page still use them for ping, chat, files and ports.
pub const APP: &str = "hp2p/app";

/// Longest wait between tries to reach a peer that isn't answering, at first.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// After this many failures in a row (about ten minutes), the peer is probably off for a
/// while: try every [`SLOW_BACKOFF`] instead, so many sleeping peers behind one address
/// don't use up its rate limit on the Worker.
pub const SLOW_AFTER: u32 = 20;
pub const SLOW_BACKOFF: Duration = Duration::from_secs(300);

/// A stream the peer opened for a protocol this node handles.
pub struct Incoming {
    /// The peer's name in this node.
    pub peer: String,
    pub send: SendStream,
    pub recv: RecvStream,
}

/// A datagram from a peer, for a protocol this node handles.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub peer: String,
    pub data: Bytes,
}

/// Where a peer is: what the node is doing about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    /// The side that joined the pairing is dialing.
    Connecting,
    /// The side that hosted the pairing is waiting for the other to dial.
    Waiting,
    Connected,
    /// The last try failed; the next one comes after a backoff.
    Retrying,
    /// A connection ended; about to try again.
    Disconnected,
}

impl PeerState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PeerState::Connecting => "connecting",
            PeerState::Waiting => "waiting for the peer",
            PeerState::Connected => "connected",
            PeerState::Retrying => "retrying",
            PeerState::Disconnected => "disconnected",
        }
    }
}

/// What happened to a peer. Apps follow these to say hello, update a page or save a record.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    Connected { peer: String },
    /// The peer came back on a new connection (a reloaded page, a restarted app) and that
    /// one carries on at once. Treat it like `Connected`.
    Reconnected { peer: String },
    Disconnected { peer: String, reason: String },
    /// A try to connect failed; `failures` in a row so far.
    Retrying { peer: String, error: Arc<anyhow::Error>, failures: u32 },
    /// A line about the connection: route changes, upgrades, the report.
    Route { peer: String, text: String },
    /// The pairing record changed (last connected, route): save it to keep it.
    Record { peer: String, record: PairRecord },
}

/// A peer as the node sees it now.
#[derive(Clone)]
pub struct PeerInfo {
    pub name: String,
    pub record: PairRecord,
    pub session: Option<Arc<Session>>,
    pub state: PeerState,
    /// How long it has been in that state.
    pub since: Duration,
    pub last_error: Option<String>,
    /// Connections made since the node started.
    pub connects: u32,
}

struct Slot {
    record: PairRecord,
    session: Option<Arc<Session>>,
    state: PeerState,
    since: Instant,
    last_error: Option<String>,
    connects: u32,
    /// Which keep-connected loop owns this slot; a removed and re-added peer gets a new one.
    generation: u64,
}

struct Inner {
    opts: Options,
    peers: Mutex<HashMap<String, Slot>>,
    streams: Mutex<HashMap<String, mpsc::Sender<Incoming>>>,
    datagrams: Mutex<HashMap<String, mpsc::Sender<Datagram>>>,
    events: broadcast::Sender<NodeEvent>,
    generation: Mutex<u64>,
}

/// Keeps paired devices connected and routes their streams and datagrams by protocol.
/// Cheap to clone; every clone is the same node.
#[derive(Clone)]
pub struct Node(Arc<Inner>);

impl Node {
    /// `opts` is used to reconnect; an empty `opts.worker` means each pairing's own Worker.
    pub fn new(opts: Options) -> Node {
        let (events, _) = broadcast::channel(256);
        Node(Arc::new(Inner {
            opts,
            peers: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            datagrams: Mutex::new(HashMap::new()),
            events,
            generation: Mutex::new(0),
        }))
    }

    /// Follow what happens to every peer.
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.0.events.subscribe()
    }

    /// Take the streams peers open for `proto`. A later call for the same name replaces
    /// the earlier handler. Only peers whose pairing grants `proto` reach it (see
    /// [`PairRecord::grants`]); streams for a protocol nobody handles, or that the handler
    /// is too far behind to take, are dropped.
    pub fn handle(&self, proto: &str) -> mpsc::Receiver<Incoming> {
        let (tx, rx) = mpsc::channel(64);
        self.0.streams.lock().unwrap().insert(proto.to_string(), tx);
        rx
    }

    /// Take the datagrams peers send for `proto`. When the app falls behind, new datagrams
    /// are dropped rather than queued: they are unreliable anyway.
    pub fn datagrams(&self, proto: &str) -> mpsc::Receiver<Datagram> {
        let (tx, rx) = mpsc::channel(256);
        self.0.datagrams.lock().unwrap().insert(proto.to_string(), tx);
        rx
    }

    /// Keep a saved pairing connected from now on, as `name`. Replaces a peer of that name.
    pub fn add(&self, name: &str, record: PairRecord) {
        self.add_inner(name, record, None);
    }

    /// Keep a session that is already up (one just paired) connected, as `name`.
    pub fn add_session(&self, name: &str, session: Session) {
        let record = session.pair_record();
        self.add_inner(name, record, Some(session));
    }

    fn add_inner(&self, name: &str, record: PairRecord, first: Option<Session>) {
        // A session that is already up is usable as soon as this returns.
        let first = first.map(Arc::new);
        let generation = {
            let mut g = self.0.generation.lock().unwrap();
            *g += 1;
            *g
        };
        let old = self.0.peers.lock().unwrap().insert(
            name.to_string(),
            Slot {
                record,
                session: first.clone(),
                state: if first.is_some() { PeerState::Connected } else { PeerState::Connecting },
                since: Instant::now(),
                last_error: None,
                connects: 0,
                generation,
            },
        );
        if let Some(s) = old.and_then(|o| o.session) {
            s.conn.close(0u32.into(), b"replaced");
        }
        let node = self.clone();
        let name = name.to_string();
        platform::spawn(async move { node.keep_connected(name, generation, first).await });
    }

    /// Stop keeping `name` connected and close its connection. False if there was none.
    pub fn remove(&self, name: &str) -> bool {
        let Some(slot) = self.0.peers.lock().unwrap().remove(name) else { return false };
        if let Some(s) = slot.session {
            s.conn.close(0u32.into(), b"forgotten");
        }
        true
    }

    /// Peer names, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.0.peers.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    pub fn info(&self, name: &str) -> Option<PeerInfo> {
        let peers = self.0.peers.lock().unwrap();
        let s = peers.get(name)?;
        Some(PeerInfo {
            name: name.to_string(),
            record: s.record.clone(),
            session: s.session.clone(),
            state: s.state,
            since: s.since.elapsed(),
            last_error: s.last_error.clone(),
            connects: s.connects,
        })
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.names().iter().filter_map(|n| self.info(n)).collect()
    }

    /// The live session to `name`, or why there isn't one.
    pub fn session(&self, name: &str) -> Result<Arc<Session>> {
        let peers = self.0.peers.lock().unwrap();
        let p = peers.get(name).ok_or_else(|| anyhow!("no peer called {name}"))?;
        p.session.clone().ok_or_else(|| anyhow!("{name} isn't connected right now ({})", p.state.as_str()))
    }

    /// Open a stream to `name` for `proto`.
    pub async fn open(&self, name: &str, proto: &str) -> Result<(SendStream, RecvStream)> {
        let s = self.session(name)?;
        if proto == APP { s.open().await } else { s.open_proto(proto).await }
    }

    /// Send `name` an unreliable datagram for `proto`.
    pub fn send_datagram(&self, name: &str, proto: &str, data: &[u8]) -> Result<()> {
        self.session(name)?.send_datagram(proto, data)
    }

    fn emit(&self, e: NodeEvent) {
        let _ = self.0.events.send(e);
    }

    /// Update `name`'s slot if this loop still owns it; false if it was removed or replaced.
    fn update(&self, name: &str, generation: u64, f: impl FnOnce(&mut Slot)) -> bool {
        let mut peers = self.0.peers.lock().unwrap();
        match peers.get_mut(name) {
            Some(s) if s.generation == generation => {
                f(s);
                true
            }
            _ => false,
        }
    }

    fn set_state(&self, name: &str, generation: u64, state: PeerState, err: Option<String>) -> bool {
        self.update(name, generation, |s| {
            if s.state != state {
                s.since = Instant::now();
            }
            s.state = state;
            if err.is_some() {
                s.last_error = err;
            }
        })
    }

    /// Keep one peer connected: reconnect whenever the connection drops, with backoff.
    async fn keep_connected(self, name: String, generation: u64, mut first: Option<Arc<Session>>) {
        let mut backoff = Duration::from_secs(1);
        let mut failures = 0u32;
        loop {
            let s = match first.take() {
                Some(s) => Ok(s),
                None => {
                    let rec = {
                        let peers = self.0.peers.lock().unwrap();
                        match peers.get(&name) {
                            Some(s) if s.generation == generation => s.record.clone(),
                            _ => return,
                        }
                    };
                    let state = if rec.role == "host" { PeerState::Waiting } else { PeerState::Connecting };
                    self.set_state(&name, generation, state, None);
                    crate::reconnect(self.0.opts.clone(), &rec).await.map(Arc::new)
                }
            };
            match s {
                Ok(s) => {
                    backoff = Duration::from_secs(1);
                    failures = 0;
                    if !self.run(&name, generation, s, false).await {
                        return;
                    }
                }
                Err(e) => {
                    failures += 1;
                    let msg = format!("{e:#}");
                    if !self.set_state(&name, generation, PeerState::Retrying, Some(msg)) {
                        return;
                    }
                    self.emit(NodeEvent::Retrying { peer: name.clone(), error: Arc::new(e), failures });
                    platform::sleep(backoff).await;
                    backoff = if failures >= SLOW_AFTER { SLOW_BACKOFF } else { (backoff * 2).min(MAX_BACKOFF) };
                }
            }
        }
    }

    /// Carry one session until it ends, and any newer connection that takes over from it.
    /// False when the peer was removed meanwhile.
    async fn run(&self, name: &str, generation: u64, s: Arc<Session>, mut resumed: bool) -> bool {
        let mut s = s;
        loop {
            let record = s.pair_record();
            let owned = self.update(name, generation, |slot| {
                slot.session = Some(s.clone());
                slot.connects += 1;
                slot.record = record.clone();
                slot.state = PeerState::Connected;
                slot.since = Instant::now();
            });
            if !owned {
                s.conn.close(0u32.into(), b"forgotten");
                return false;
            }
            self.emit(NodeEvent::Record { peer: name.to_string(), record });
            self.emit(if resumed {
                NodeEvent::Reconnected { peer: name.to_string() }
            } else {
                NodeEvent::Connected { peer: name.to_string() }
            });
            self.pump(name, &s);
            let reason = s.conn.closed().await;
            let gone = !self.update(name, generation, |slot| slot.session = None);
            // The peer came back on a new connection: carry on with that one at once.
            if let Some(next) = s.take_newer() {
                if gone {
                    next.conn.close(0u32.into(), b"forgotten");
                    return false;
                }
                s = Arc::new(next);
                resumed = true;
                continue;
            }
            s.endpoint.close().await;
            if gone {
                return false;
            }
            self.set_state(name, generation, PeerState::Disconnected, Some(reason.to_string()));
            self.emit(NodeEvent::Disconnected { peer: name.to_string(), reason: reason.to_string() });
            return true;
        }
    }

    /// Route a session's streams, datagrams and events until its connection closes.
    fn pump(&self, name: &str, s: &Arc<Session>) {
        // Streams opened the older way go to the APP handler.
        {
            let (node, name, s) = (self.clone(), name.to_string(), s.clone());
            platform::spawn(async move {
                while let Some((send, recv)) = until_closed(&s, s.accept()).await.flatten() {
                    node.deliver(&name, APP, send, recv);
                }
            });
        }
        {
            let (node, name, s) = (self.clone(), name.to_string(), s.clone());
            platform::spawn(async move {
                while let Some((proto, send, recv)) = until_closed(&s, s.accept_proto()).await.flatten() {
                    node.deliver(&name, &proto, send, recv);
                }
            });
        }
        {
            let (node, name, s) = (self.clone(), name.to_string(), s.clone());
            platform::spawn(async move {
                while let Some((proto, data)) = s.read_datagram().await {
                    if !node.allows(&name, &proto) {
                        continue;
                    }
                    let tx = node.0.datagrams.lock().unwrap().get(&proto).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.try_send(Datagram { peer: name.clone(), data });
                    }
                }
            });
        }
        {
            let (node, name, s) = (self.clone(), name.to_string(), s.clone());
            platform::spawn(async move {
                while let Some(text) = until_closed(&s, s.next_event()).await.flatten() {
                    node.emit(NodeEvent::Route { peer: name.clone(), text });
                }
            });
        }
    }

    /// Whether `name`'s pairing lets it use `proto` here.
    pub fn allows(&self, name: &str, proto: &str) -> bool {
        self.0.peers.lock().unwrap().get(name).is_some_and(|s| s.record.allows(proto))
    }

    /// Set which protocols `name` may open here; None allows all. The new record comes as
    /// [`NodeEvent::Record`], to save.
    pub fn set_grants(&self, name: &str, grants: Option<Vec<String>>) -> bool {
        let rec = {
            let mut peers = self.0.peers.lock().unwrap();
            let Some(s) = peers.get_mut(name) else { return false };
            s.record.grants = grants;
            s.record.clone()
        };
        self.emit(NodeEvent::Record { peer: name.to_string(), record: rec });
        true
    }

    fn deliver(&self, name: &str, proto: &str, send: SendStream, recv: RecvStream) {
        if !self.allows(name, proto) {
            tracing::info!("{name} isn't allowed to open {proto} here; refused");
            return;
        }
        let tx = self.0.streams.lock().unwrap().get(proto).cloned();
        match tx {
            Some(tx) => {
                if tx.try_send(Incoming { peer: name.to_string(), send, recv }).is_err() {
                    tracing::info!("the {proto} handler is behind; dropped a stream from {name}");
                }
            }
            None => tracing::debug!("{name} opened a stream for {proto}, which nothing here handles"),
        }
    }
}

/// `f`'s output, or None once the session's connection has closed.
async fn until_closed<T>(s: &Session, f: impl std::future::Future<Output = T>) -> Option<T> {
    use futures::future::{Either, select};
    let f = std::pin::pin!(f);
    let closed = std::pin::pin!(s.conn.closed());
    match select(f, closed).await {
        Either::Left((v, _)) => Some(v),
        Either::Right(_) => None,
    }
}

/// Needs a running Worker: `cd worker && npm run dev`, then
/// `HP2P_TEST_WORKER=http://127.0.0.1:8787 cargo test -p hp2p --lib node`. Skipped without it.
#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn named_streams_datagrams_and_reconnect() {
        let Ok(worker) = std::env::var("HP2P_TEST_WORKER") else {
            eprintln!("skipped: set HP2P_TEST_WORKER to a running Worker");
            return;
        };
        let t = Duration::from_secs(30);
        let mut opts = Options::new(worker.clone());
        opts.webrtc = false;
        let hosting = crate::host(opts.clone()).await.unwrap();
        let code = hosting.code.to_string();
        let (a, b) = tokio::join!(hosting.wait(), crate::join(opts.clone(), &code));
        let (a, b) = (a.unwrap(), b.unwrap());
        let (ra, rb) = (a.pair_record(), b.pair_record());

        let (na, nb) = (Node::new(opts.clone()), Node::new(opts.clone()));
        let mut echo = nb.handle("test/echo");
        let mut dgrams = nb.datagrams("test/dgram");
        let mut events = na.subscribe();
        na.add_session("b", a);
        nb.add_session("a", b);
        tokio::spawn(async move {
            while let Some(mut i) = echo.recv().await {
                assert_eq!(i.peer, "a");
                tokio::spawn(async move {
                    let got = i.recv.read_to_end(1024).await.unwrap();
                    i.send.write_all(&got).await.unwrap();
                    i.send.finish().unwrap();
                });
            }
        });

        // A named stream reaches its handler and nothing else.
        let (mut s, mut r) = na.open("b", "test/echo").await.unwrap();
        s.write_all(b"hello").await.unwrap();
        s.finish().unwrap();
        assert_eq!(timeout(t, r.read_to_end(1024)).await.unwrap().unwrap(), b"hello");

        // Datagrams too (sent a few times: they are unreliable).
        let got = timeout(t, async {
            loop {
                na.send_datagram("b", "test/dgram", b"ping").unwrap();
                if let Ok(Some(d)) = timeout(Duration::from_millis(300), dgrams.recv()).await {
                    break d;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!((got.peer.as_str(), &got.data[..]), ("a", &b"ping"[..]));

        // The joining side restarts (a new node from its saved record): the host takes the
        // new connection over and named streams work again.
        nb.remove("a");
        drop(nb);
        let nb2 = Node::new(opts.clone());
        let mut echo2 = nb2.handle("test/echo");
        nb2.add("a", rb);
        timeout(t, async {
            // The old connection ends (it was forgotten there), then the new one comes up.
            while !matches!(events.recv().await, Ok(NodeEvent::Disconnected { .. })) {}
            while !matches!(events.recv().await, Ok(NodeEvent::Reconnected { .. } | NodeEvent::Connected { .. })) {}
        })
        .await
        .expect("the host saw the peer come back");
        tokio::spawn(async move {
            while let Some(mut i) = echo2.recv().await {
                let got = i.recv.read_to_end(1024).await.unwrap();
                i.send.write_all(&got).await.unwrap();
                i.send.finish().unwrap();
            }
        });
        let (mut s, mut r) = timeout(t, async {
            loop {
                if let Ok(x) = na.open("b", "test/echo").await {
                    break x;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .unwrap();
        s.write_all(b"again").await.unwrap();
        s.finish().unwrap();
        assert_eq!(timeout(t, r.read_to_end(1024)).await.unwrap().unwrap(), b"again");
        assert!(na.remove("b") && !na.remove("b"));
        let _ = ra;
    }
}

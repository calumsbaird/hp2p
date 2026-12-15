//! hp2p: one binary that is both a background daemon and its client, like Tailscale or
//! Syncthing.
//!
//! `hp2p up` starts the daemon. It keeps the pinned pairings of every paired peer and holds
//! a warm connection to each, so the move from the relay to a direct path happens once, not
//! per command. Every other command talks to the daemon over a Unix socket in the hp2p home
//! directory and starts it first if it isn't running. Each command opens a new stream on the
//! existing connection, so nothing has to reconnect.
//!
//! Streams between daemons start with one byte: `p` ping and `c` chat (as in the demo page,
//! so a browser can pair with a daemon), `h` hello (the sender's host name), `f` a file and
//! `t` a TCP forward.
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use hp2p::{
    Invite, InviteSpec, KeyIdentity, NodeEvent, Options, PairRecord, Session,
    demo::{self, ChatOut},
    errors::{self, ErrorReport},
};
use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    sync::broadcast,
};

const USAGE: &str = "hp2p: pair devices once, then send files, forward ports and chat over a warm peer-to-peer link.

Everyday:
  hp2p                          start (with the settings from last time) and show what's connected
  hp2p pair                     show a QR code, a link and a code for another device to join
                                (one device, 10 minutes)
  hp2p pair CODE|LINK           join with a code or invite another device made
  hp2p invite [--uses N] [--expires 7d] [--words 6]
                                an invite to write down or send (email, Signal): a code of
                                6 words and a link; devices pair with it while it lasts, with
                                nobody at this one (default: 1 use, 24h; --uses 0: no limit)
  hp2p invites                  this device's invites, with their codes and links
  hp2p revoke ID                withdraw an invite
  hp2p key enroll [--name NAME] with a security key (YubiKey): touch it here once, and any
                                device you touch it on later can reach this one, with no code
  hp2p key connect [NAME]       touch the key and pair with the key's other devices (or one)
  hp2p key                      this device's key enrollment and the key's devices
  hp2p key setup | leave        make the key's hp2p credential (once per key) | stop
                                (needs libfido2's tools: `apt install fido2-tools`)
  hp2p group                    this device's group: devices you pair with join it, and then
                                every device in it trusts them, with no more pairing
  hp2p group add-key            add a security key (YubiKey) as a root: it can sign devices in
  hp2p group retire ROOT|file   retire a root (`file`: this device's key file, so only your
                                security keys remain); members stay in
  hp2p group revoke NAME        cut a device off from every device in the group
  hp2p group admit NAME|me      sign in a device that's waiting (a touch, if no root is here)
  hp2p group leave | off | on   leave the group | stay out of groups | allow them again
  hp2p group list               every group this device is in
  --group NAME                  on pair, invite and any group command: a group of its own,
                                apart from the default one (`hp2p group create --group NAME`)
  hp2p allow NAME all|PROTO,... which protocols a paired device may use here
                                (pair and invite take --allow too; default all)
  hp2p status                   paired devices, the route each one uses, and why
  hp2p unpair NAME              forget a paired device
  hp2p doctor                   check this device's connection and say what to fix
  hp2p install-service          start hp2p at login (systemd user service)

Using a connection:
  hp2p send NAME FILE           send a file
  hp2p recv [--dir DIR] [--once]
                                wait for incoming files (they always land in the inbox;
                                --dir changes the inbox for good)
  hp2p chat NAME TEXT           send a chat line (shows up on the web page)
  hp2p forward PORT [--remove]  let paired devices reach 127.0.0.1:PORT on this one
  hp2p open NAME PORT [--listen ADDR]
                                reach a device's forwarded PORT at ADDR here
                                (default 127.0.0.1:PORT) until you press Ctrl-C

Settings (remembered until you change them):
  hp2p up --worker URL          use another HP2P Worker (the default is hp2p.csbaird.com)
  hp2p up --no-reports          stop sending error and connection reports to the Worker
                                (--reports turns them back on; or set HP2P_NO_REPORTS=1)
  hp2p up --foreground          run in the foreground, as the service does
  hp2p down                     stop hp2p
  hp2p uninstall-service        stop starting hp2p at login

NAME is a device's name, its host name or the start of its id; `hp2p status` lists them.
State lives in $HP2P_HOME (default ~/.local/share/hp2p).";

use hp2p::DEFAULT_WORKER;
/// The one-line installer this build came from (`HP2P_INSTALL_URL` at build time), for the
/// pairing instructions shown to another Linux machine.
const INSTALL_URL: Option<&str> = option_env!("HP2P_INSTALL_URL");

const HELLO: u8 = b'h';
const FILE: u8 = b'f';
const TCP: u8 = b't';
const MAX_NAME: usize = 255;

// ---------- paths and config ----------

fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("HP2P_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(h);
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| ".".into())).join(".local/share"));
    base.join("hp2p")
}

fn socket_path() -> PathBuf {
    home().join("hp2p.sock")
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Config {
    #[serde(default)]
    worker: String,
    #[serde(default)]
    inbox: Option<PathBuf>,
    #[serde(default)]
    forwarded: Vec<u16>,
    /// Don't send error or connection reports to the Worker (`hp2p up --no-reports`).
    #[serde(default)]
    no_reports: bool,
    /// Stay out of device groups: don't make one on the first pairing, and don't join one
    /// a paired device offers (`hp2p group off`).
    #[serde(default)]
    no_groups: bool,
}

impl Config {
    fn load() -> Config {
        std::fs::read(home().join("config.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    fn save(&self) -> Result<()> {
        write_private(&home().join("config.json"), &serde_json::to_vec_pretty(self)?)
    }
    fn inbox(&self) -> PathBuf {
        self.inbox.clone().unwrap_or_else(|| home().join("inbox"))
    }
}

/// A saved pairing plus what this device calls the peer.
#[derive(Clone, Serialize, Deserialize)]
struct PeerFile {
    name: String,
    #[serde(default)]
    hostname: Option<String>,
    record: PairRecord,
    /// The peer's group key, pinned at its first group hello: if the group revokes it,
    /// this pairing goes too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<String>,
    /// Made through the group lobby rather than a code: the peer must stay a member.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    group: bool,
    /// The device group this pairing belongs to, if not the default one (`--group NAME`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_name: Option<String>,
}

impl PeerFile {
    fn in_group(&self) -> &str {
        self.group_name.as_deref().unwrap_or(DEFAULT_GROUP)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        make_private_dir(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    std::io::Write::write_all(&mut f, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn make_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("creating {}", dir.display()))
}

fn hostname() -> String {
    if let Ok(n) = std::env::var("HP2P_NAME")
        && !n.trim().is_empty()
    {
        return n.trim().to_string();
    }
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "device".into())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------- daemon state ----------

struct Daemon {
    cfg: Mutex<Config>,
    /// Saved pairings by name; the node keeps each one connected.
    peers: Mutex<HashMap<String, PeerFile>>,
    node: hp2p::Node,
    events: broadcast::Sender<Value>,
    stop: tokio::sync::Notify,
    /// This device's invites by id, kept in invites.json.
    invites: Mutex<HashMap<u32, Invite>>,
    /// This device's security key enrollment, kept in key.json, and its lobby.
    key: Mutex<Option<KeyIdentity>>,
    key_lobby: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// This device's groups by name: the default one (group.json, member.key, roots/ in
    /// the state directory) and any named ones (groups/NAME/), each with its lobby.
    groups: Mutex<BTreeMap<String, G>>,
}

type D = Arc<Daemon>;

impl Daemon {
    fn emit(&self, v: Value) {
        println!("{v}");
        let _ = self.events.send(v);
    }

    /// Report an error to the Worker's telemetry in the background (see `hp2p::errors`).
    fn report(&self, code: &str, stage: &'static str, e: &anyhow::Error) {
        let worker = self.cfg.lock().unwrap().worker.clone();
        let stage = errors::stage_of(e, stage);
        errors::spawn_report(&worker, ErrorReport::new(code, "daemon", stage, e));
    }

    fn opts(&self) -> Result<Options> {
        let worker = self.cfg.lock().unwrap().worker.clone();
        Ok(Options::new(if worker.is_empty() { DEFAULT_WORKER.to_string() } else { worker }))
    }

    /// Find a peer by name, host name or the start of its id.
    fn resolve(&self, q: &str) -> Result<String> {
        let peers = self.peers.lock().unwrap();
        if peers.contains_key(q) {
            return Ok(q.into());
        }
        let hits: Vec<&String> = peers
            .iter()
            .filter(|(_, p)| p.hostname.as_deref() == Some(q) || (q.len() >= 4 && p.record.peer.starts_with(q)))
            .map(|(n, _)| n)
            .collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => bail!("no peer called {q} (see `hp2p status`)"),
            _ => bail!("{q} matches more than one peer; use its name"),
        }
    }

    fn session(&self, name: &str) -> Result<Arc<Session>> {
        self.node.session(name)
    }

    fn save_peer(&self, name: &str) -> Result<()> {
        // Written under the lock, so a pairing dropped meanwhile can't be written back.
        let peers = self.peers.lock().unwrap();
        if let Some(f) = peers.get(name) {
            write_private(&home().join("peers").join(format!("{name}.json")), &serde_json::to_vec_pretty(f)?)?;
        }
        Ok(())
    }
}

fn unique_name(peers: &HashMap<String, PeerFile>, want: &str) -> String {
    let clean: String = want
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    let base = if clean.is_empty() || clean.starts_with('.') { "peer".to_string() } else { clean };
    if !peers.contains_key(&base) {
        return base;
    }
    (2..).map(|i| format!("{base}-{i}")).find(|n| !peers.contains_key(n)).unwrap()
}

/// Follow the node: say hello to each peer that connects, pass its events on, and handle
/// the streams peers open (ping, chat, hello, files, ports).
fn serve(d: D) {
    let mut ev = d.node.subscribe();
    let d2 = d.clone();
    tokio::spawn(async move {
        loop {
            let e = match ev.recv().await {
                Ok(e) => e,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return,
            };
            match e {
                NodeEvent::Connected { peer } | NodeEvent::Reconnected { peer } => {
                    d2.emit(json!({"event": "connected", "peer": peer}));
                    // The side that dials opens the group hello; the other answers it below.
                    if d2.node.info(&peer).is_some_and(|p| p.record.role == "join") {
                        tokio::spawn(group_hello(d2.clone(), peer.clone(), None));
                    }
                    let d3 = d2.clone();
                    tokio::spawn(async move {
                        let host = hostname();
                        if let Ok((mut send, _recv)) = d3.node.open(&peer, hp2p::node::APP).await {
                            let mut buf = vec![HELLO];
                            buf.extend_from_slice(&(host.len() as u16).to_be_bytes());
                            buf.extend_from_slice(host.as_bytes());
                            let _ = send.write_all(&buf).await;
                            let _ = send.finish();
                        }
                    });
                }
                NodeEvent::Disconnected { peer, reason } => {
                    d2.emit(json!({"event": "disconnected", "peer": peer, "reason": reason}));
                }
                NodeEvent::Retrying { error, failures, .. } => {
                    // A peer that's simply offline fails every time; report an outage once,
                    // on the third failure in a row.
                    if failures == 3 {
                        d2.report("session.reconnect", "relay", &error);
                    }
                }
                NodeEvent::Route { peer, text } => d2.emit(json!({"event": "route", "peer": peer, "text": text})),
                _ => {}
            }
        }
    });
    let mut hellos = d.node.handle(hp2p::group::PROTO);
    let d3 = d.clone();
    tokio::spawn(async move {
        while let Some(i) = hellos.recv().await {
            tokio::spawn(group_hello(d3.clone(), i.peer, Some((i.send, i.recv))));
        }
    });
    let mut incoming = d.node.handle(hp2p::node::APP);
    tokio::spawn(async move {
        while let Some(i) = incoming.recv().await {
            let d = d.clone();
            tokio::spawn(async move {
                let name = i.peer;
                if let Err(e) = on_stream(d.clone(), &name, i.send, i.recv).await {
                    d.report("stream.incoming", "stream", &e);
                    d.emit(json!({"event": "stream_error", "peer": name, "error": format!("{e:#}")}));
                }
            });
        }
    });
}

async fn read_name(recv: &mut RecvStream) -> Result<String> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_NAME {
        bail!("name too long");
    }
    let mut b = vec![0u8; n];
    recv.read_exact(&mut b).await?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

async fn on_stream(d: D, peer: &str, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind).await?;
    match kind[0] {
        demo::PING => {
            demo::echo(send, recv).await;
        }
        demo::CHAT => {
            while let Some(m) = demo::read_chat(&mut recv).await {
                d.emit(json!({"event": "chat", "peer": peer, "text": m}));
            }
        }
        HELLO => {
            let host = read_name(&mut recv).await?;
            let changed = {
                let mut peers = d.peers.lock().unwrap();
                match peers.get_mut(peer) {
                    Some(p) if p.hostname.as_deref() != Some(host.as_str()) => {
                        p.hostname = Some(host.clone());
                        true
                    }
                    _ => false,
                }
            };
            if changed {
                d.save_peer(peer)?;
            }
        }
        FILE => receive_file(d, peer, send, recv).await?,
        TCP => {
            let mut port = [0u8; 2];
            recv.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            if !d.cfg.lock().unwrap().forwarded.contains(&port) {
                send.write_all(&[1]).await?;
                let _ = send.finish();
                d.emit(json!({"event": "forward_refused", "peer": peer, "port": port}));
                return Ok(());
            }
            let tcp = match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(t) => t,
                Err(e) => {
                    send.write_all(&[2]).await?;
                    let _ = send.finish();
                    bail!("connecting to local port {port}: {e}");
                }
            };
            send.write_all(&[0]).await?;
            pipe(tcp, send, recv).await;
        }
        k => bail!("unknown stream kind {k}"),
    }
    Ok(())
}

/// Copy a TCP connection to a stream pair and back until both sides finish.
async fn pipe(tcp: TcpStream, mut send: SendStream, mut recv: RecvStream) {
    let (mut tr, mut tw) = tcp.into_split();
    let up = async {
        let _ = tokio::io::copy(&mut tr, &mut send).await;
        let _ = send.finish();
    };
    let down = async {
        let _ = tokio::io::copy(&mut recv, &mut tw).await;
        let _ = tw.shutdown().await;
    };
    tokio::join!(up, down);
}

fn safe_file_name(name: &str) -> String {
    let base = Path::new(name).file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let clean: String = base.chars().filter(|c| !c.is_control() && *c != '/' && *c != '\\').collect();
    if clean.is_empty() || clean == "." || clean == ".." { "file".into() } else { clean }
}

fn free_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    (1..).map(|i| dir.join(format!("{stem} ({i}){ext}"))).find(|p| !p.exists()).unwrap()
}

async fn receive_file(d: D, peer: &str, mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let name = safe_file_name(&read_name(&mut recv).await?);
    let mut size = [0u8; 8];
    recv.read_exact(&mut size).await?;
    let size = u64::from_be_bytes(size);
    let dir = d.cfg.lock().unwrap().inbox();
    make_private_dir(&dir)?;
    let part = dir.join(format!(".{name}.{}.partial", now_secs()));
    let started = Instant::now();
    let mut f = tokio::fs::File::create(&part).await?;
    let got = tokio::io::copy(&mut (&mut recv).take(size), &mut f).await?;
    f.flush().await?;
    drop(f);
    if got != size {
        let _ = tokio::fs::remove_file(&part).await;
        bail!("{name}: got {got} of {size} bytes");
    }
    let path = free_path(&dir, &name);
    tokio::fs::rename(&part, &path).await?;
    send.write_all(&got.to_be_bytes()).await?;
    let _ = send.finish();
    let _ = send.stopped().await;
    d.emit(json!({"event": "received", "peer": peer, "path": path, "bytes": got, "ms": started.elapsed().as_millis() as u64}));
    Ok(())
}

// ---------- the daemon's command socket ----------

struct Reply {
    w: tokio::net::unix::OwnedWriteHalf,
}

impl Reply {
    async fn send(&mut self, v: Value) -> Result<()> {
        let mut line = serde_json::to_vec(&v)?;
        line.push(b'\n');
        self.w.write_all(&line).await?;
        Ok(())
    }
    async fn msg(&mut self, text: impl Into<String>) -> Result<()> {
        self.send(json!({"msg": text.into()})).await
    }
}

async fn daemon(worker: Option<String>, no_reports: Option<bool>) -> Result<()> {
    let dir = home();
    make_private_dir(&dir)?;
    let sock = socket_path();
    if UnixStream::connect(&sock).await.is_ok() {
        bail!("the daemon is already running");
    }
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).with_context(|| format!("binding {}", sock.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
    }
    let mut cfg = Config::load();
    if let Some(w) = worker.or_else(|| std::env::var("HP2P_WORKER").ok()).filter(|w| !w.is_empty()) {
        cfg.worker = w.trim_end_matches('/').to_string();
        cfg.save()?;
    } else if cfg.worker.is_empty() {
        cfg.worker = DEFAULT_WORKER.trim_end_matches('/').to_string();
        cfg.save()?;
    }
    if no_reports.is_some_and(|n| n != cfg.no_reports) {
        cfg.no_reports = no_reports.unwrap();
        cfg.save()?;
    }
    if cfg.no_reports {
        errors::set_enabled(false);
    }
    let (events, _) = broadcast::channel(256);
    let d: D = Arc::new(Daemon {
        cfg: Mutex::new(cfg),
        peers: Mutex::new(HashMap::new()),
        // An empty Worker means: the one each pairing was made on.
        node: hp2p::Node::new(Options::new(String::new())),
        events,
        stop: tokio::sync::Notify::new(),
        invites: Mutex::new(load_invites()),
        key: Mutex::new(load_key()),
        key_lobby: Mutex::new(None),
        groups: Mutex::new(load_groups()?),
    });
    serve(d.clone());
    // Keep each live invite's lobby open; drop the ones that ran out while hp2p was off.
    let ids: Vec<u32> = d.invites.lock().unwrap().keys().copied().collect();
    for id in ids {
        tokio::spawn(serve_invite(d.clone(), id));
    }
    // Enrolled with a security key: keep its lobby open.
    start_key_lobby(&d);
    // In a group: keep its lobby open and reach its other members.
    for g in d.all_groups() {
        start_group(&d, &g);
    }
    // Load saved pairings and keep each one connected.
    let peers_dir = dir.join("peers");
    if let Ok(rd) = std::fs::read_dir(&peers_dir) {
        for e in rd.flatten() {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<PeerFile>(&b).ok()) {
                Some(f) => {
                    let name = f.name.clone();
                    let record = f.record.clone();
                    d.peers.lock().unwrap().insert(name.clone(), f);
                    d.node.add(&name, record);
                }
                None => eprintln!("skipping unreadable pairing {}", path.display()),
            }
        }
    }
    // A crash from the last run, saved by the panic hook: report it now.
    let crash = dir.join("last-crash.json");
    if let Some(r) = std::fs::read(&crash).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
        let _ = std::fs::remove_file(&crash);
        for l in r["log"].as_array().into_iter().flatten() {
            errors::log(format!("(previous run) {}", l.as_str().unwrap_or("")));
        }
        let e = anyhow!("{}", r["message"].as_str().unwrap_or("panic"));
        d.report("daemon.panic", "local", &e);
    }
    d.emit(json!({"event": "up", "home": dir, "worker": d.cfg.lock().unwrap().worker, "peers": d.peers.lock().unwrap().len()}));
    loop {
        tokio::select! {
            a = listener.accept() => {
                let (stream, _) = a?;
                let d = d.clone();
                tokio::spawn(async move {
                    let (r, w) = stream.into_split();
                    let mut reply = Reply { w };
                    let mut lines = BufReader::new(r).lines();
                    let req = match lines.next_line().await {
                        Ok(Some(l)) => l,
                        _ => return,
                    };
                    let res = match serde_json::from_str::<Value>(&req) {
                        Ok(v) => {
                            let cmd = str_arg(&v, "cmd").unwrap_or("none").chars().take(16).collect::<String>();
                            let code = if cmd == "pair" {
                                if str_arg(&v, "code").is_some() { "pair.join".to_string() } else { "pair.host".to_string() }
                            } else {
                                format!("cmd.{cmd}")
                            };
                            let r = handle(d.clone(), v, &mut reply, lines).await;
                            if let Some(e) = r.as_ref().err().filter(|e| !is_user_slip(&format!("{e:#}"))) {
                                d.report(&code, if cmd == "pair" { "pairing" } else { "local" }, e);
                            }
                            r
                        }
                        Err(e) => Err(anyhow!("bad request: {e}")),
                    };
                    let last = match res {
                        Ok(()) => json!({"done": true}),
                        Err(e) => json!({"error": format!("{e:#}")}),
                    };
                    let _ = reply.send(last).await;
                });
            }
            _ = d.stop.notified() => break,
        }
    }
    let _ = std::fs::remove_file(&sock);
    let sessions: Vec<Arc<Session>> = d.node.peers().into_iter().filter_map(|p| p.session).collect();
    for s in sessions {
        s.conn.close(0u32.into(), b"daemon stopping");
        s.endpoint.close().await;
    }
    Ok(())
}

fn str_arg<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str()).filter(|s| !s.is_empty())
}

async fn handle(
    d: D,
    req: Value,
    reply: &mut Reply,
    mut lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
) -> Result<()> {
    match str_arg(&req, "cmd").unwrap_or("") {
        "ping" => reply.send(json!({"pong": true, "build": BUILD})).await,
        "down" => {
            reply.msg("hp2p stopped").await?;
            d.stop.notify_one();
            Ok(())
        }
        "pair" => pair(d, &req, reply).await,
        "invite" => invite_cmd(d, &req, reply).await,
        "key_status" => key_status(&d, reply).await,
        "key_enroll" => key_enroll(d, &req, reply).await,
        "key_devices" => key_devices(&d, &req, reply).await,
        "key_connect" => key_connect(&d, &req, reply).await,
        "key_leave" => key_leave(&d, reply).await,
        // Boxed: its future is large, and `handle` is as large as its largest arm.
        "group" => Box::pin(group_cmd(d.clone(), &req, reply)).await,
        "invites" => {
            let mut all: Vec<Invite> = d.invites.lock().unwrap().values().cloned().collect();
            all.sort_by_key(|i| i.created_at);
            if all.is_empty() {
                return reply.msg("no invites; make one with `hp2p invite`").await;
            }
            let lines: Vec<String> =
                all.iter().map(|i| format!("{}\n  code {}\n  link {}", describe_invite(i), i.code(), i.link())).collect();
            reply.send(json!({"msg": lines.join("\n\n"), "invites": all.iter().map(|i| json!({"id": i.id, "code": i.code(), "link": i.link(), "expires_at": i.expires_at, "uses_left": i.uses_left, "used": i.used})).collect::<Vec<_>>()})).await
        }
        "revoke" => {
            let id: u32 = str_arg(&req, "id").ok_or_else(|| anyhow!("usage: hp2p revoke ID"))?.parse().context("usage: hp2p revoke ID")?;
            if !d.invites.lock().unwrap().contains_key(&id) {
                bail!("no invite {id} here (`hp2p invites` lists them)");
            }
            drop_invite(&d, id, "withdrawn").await;
            reply.msg(format!("withdrew invite {id}")).await
        }
        "allow" => {
            let name = d.resolve(str_arg(&req, "peer").ok_or_else(|| anyhow!("which peer?"))?)?;
            let grants = grants_arg(&req);
            if str_arg(&req, "allow").is_none() {
                bail!("usage: hp2p allow NAME all|PROTO,...");
            }
            d.node.set_grants(&name, grants.clone());
            if let Some(f) = d.peers.lock().unwrap().get_mut(&name) {
                f.record.grants = grants.clone();
            }
            d.save_peer(&name)?;
            reply.msg(match grants {
                None => format!("{name} may use everything here"),
                Some(g) if g.is_empty() => format!("{name} may use nothing here"),
                Some(g) => format!("{name} may use only: {}", g.join(", ")),
            }).await
        }
        "status" => {
            let cfg = d.cfg.lock().unwrap().clone();
            let files = d.peers.lock().unwrap().clone();
            let mut peers: Vec<Value> = d
                .node
                .peers()
                .into_iter()
                .map(|p| {
                    let name = &p.name;
                    let hostname = files.get(name).and_then(|f| f.hostname.clone());
                    let (route, rtt, report, public) = match &p.session {
                        Some(s) => {
                            let (r, rtt) = s.current_route();
                            (r, rtt.map(|d| d.as_secs_f64() * 1000.0), serde_json::to_value(s.report()).ok(), s.public_addrs())
                        }
                        None => ("none".into(), None, None, Value::Null),
                    };
                    json!({
                        "name": name, "hostname": hostname, "id": p.record.peer,
                        "browser": p.record.peer_is_browser, "role": p.record.role,
                        "state": p.state.as_str(), "for_secs": p.since.as_secs(), "connects": p.connects,
                        "route": route, "rtt_ms": rtt, "report": report, "last_error": p.last_error, "public": public,
                        "grants": p.record.grants,
                    })
                })
                .collect();
            peers.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            reply
                .send(json!({"status": {"home": home(), "worker": cfg.worker, "inbox": cfg.inbox(), "forwarded": cfg.forwarded, "peers": peers}}))
                .await
        }
        "send" => {
            let name = d.resolve(str_arg(&req, "peer").ok_or_else(|| anyhow!("which peer?"))?)?;
            let path = PathBuf::from(str_arg(&req, "path").ok_or_else(|| anyhow!("which file?"))?);
            let s = d.session(&name)?;
            let meta = tokio::fs::metadata(&path).await.with_context(|| format!("reading {}", path.display()))?;
            if !meta.is_file() {
                bail!("{} isn't a file", path.display());
            }
            let fname = safe_file_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
            let fname: String = fname.chars().take(MAX_NAME / 4).collect();
            let started = Instant::now();
            let (mut send, mut recv) = s.open().await?;
            let mut head = vec![FILE];
            head.extend_from_slice(&(fname.len() as u16).to_be_bytes());
            head.extend_from_slice(fname.as_bytes());
            head.extend_from_slice(&meta.len().to_be_bytes());
            send.write_all(&head).await?;
            let mut f = tokio::fs::File::open(&path).await?;
            let sent = tokio::io::copy(&mut f, &mut send).await?;
            send.finish()?;
            let mut ack = [0u8; 8];
            recv.read_exact(&mut ack).await.context("the peer didn't confirm the file")?;
            let ms = started.elapsed().as_millis() as u64;
            let (route, _) = s.current_route();
            let mbps = if ms > 0 { sent as f64 * 8.0 / 1000.0 / ms as f64 } else { 0.0 };
            reply
                .send(json!({"msg": format!("sent {fname} ({sent} bytes) to {name} in {ms} ms over {route} ({mbps:.1} Mbit/s)"),
                    "bytes": sent, "ms": ms, "route": route, "confirmed": u64::from_be_bytes(ack)}))
                .await
        }
        "chat" => {
            let name = d.resolve(str_arg(&req, "peer").ok_or_else(|| anyhow!("which peer?"))?)?;
            let text = str_arg(&req, "text").ok_or_else(|| anyhow!("no text"))?;
            let s = d.session(&name)?;
            let mut c = ChatOut::open(&s).await?;
            c.send(text).await?;
            reply.msg(format!("sent to {name}")).await
        }
        "recv" => {
            if let Some(dir) = str_arg(&req, "dir") {
                let dir = PathBuf::from(dir);
                make_private_dir(&dir)?;
                let cfg = {
                    let mut c = d.cfg.lock().unwrap();
                    c.inbox = Some(dir);
                    c.clone()
                };
                cfg.save()?;
            }
            let once = req.get("once").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut rx = d.events.subscribe();
            let inbox = d.cfg.lock().unwrap().inbox();
            reply.msg(format!("waiting for files from paired peers; they go into {}", inbox.display())).await?;
            loop {
                tokio::select! {
                    e = rx.recv() => match e {
                        Ok(v) if v["event"] == "received" => {
                            reply.send(json!({"msg": format!("received {} ({} bytes) from {}", v["path"].as_str().unwrap_or("?"), v["bytes"], v["peer"].as_str().unwrap_or("?")), "file": v})).await?;
                            if once { return Ok(()); }
                        }
                        Ok(v) if v["event"] == "chat" => {
                            reply.msg(format!("{}: {}", v["peer"].as_str().unwrap_or("?"), v["text"].as_str().unwrap_or(""))).await?;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => return Ok(()),
                    },
                    l = lines.next_line() => if !matches!(l, Ok(Some(_))) { return Ok(()); },
                }
            }
        }
        "forward" => {
            let port = req.get("port").and_then(|p| p.as_u64()).filter(|p| *p > 0 && *p < 65536).ok_or_else(|| anyhow!("which port?"))? as u16;
            let remove = req.get("remove").and_then(|v| v.as_bool()).unwrap_or(false);
            let cfg = {
                let mut c = d.cfg.lock().unwrap();
                c.forwarded.retain(|p| *p != port);
                if !remove {
                    c.forwarded.push(port);
                    c.forwarded.sort();
                }
                c.clone()
            };
            cfg.save()?;
            reply
                .msg(if remove {
                    format!("paired peers can no longer reach port {port}")
                } else {
                    format!("paired peers can now reach 127.0.0.1:{port} here with `hp2p open {} {port}`", hostname())
                })
                .await
        }
        "open" => {
            let name = d.resolve(str_arg(&req, "peer").ok_or_else(|| anyhow!("which peer?"))?)?;
            let port = req.get("port").and_then(|p| p.as_u64()).filter(|p| *p > 0 && *p < 65536).ok_or_else(|| anyhow!("which port?"))? as u16;
            let listen = str_arg(&req, "listen").map(String::from).unwrap_or_else(|| format!("127.0.0.1:{port}"));
            d.session(&name)?; // fail early when the peer isn't connected
            let l = TcpListener::bind(&listen).await.with_context(|| format!("listening on {listen}"))?;
            reply.send(json!({"msg": format!("{listen} now reaches port {port} on {name}; press Ctrl-C to stop"), "listen": l.local_addr()?.to_string()})).await?;
            loop {
                tokio::select! {
                    a = l.accept() => {
                        let (tcp, _) = a?;
                        let (d, name) = (d.clone(), name.clone());
                        tokio::spawn(async move {
                            if let Err(e) = open_one(&d, &name, port, tcp).await {
                                d.report("forward.open", "stream", &e);
                                d.emit(json!({"event": "forward_error", "peer": name, "port": port, "error": format!("{e:#}")}));
                            }
                        });
                    }
                    l = lines.next_line() => if !matches!(l, Ok(Some(_))) { return Ok(()); },
                }
            }
        }
        "forget" => {
            let name = d.resolve(str_arg(&req, "peer").ok_or_else(|| anyhow!("which peer?"))?)?;
            drop_peer(&d, &name);
            reply.msg(format!("forgot {name}")).await
        }
        c => bail!("unknown command {c}"),
    }
}

async fn open_one(d: &D, name: &str, port: u16, tcp: TcpStream) -> Result<()> {
    let s = d.session(name)?;
    let (mut send, mut recv) = s.open().await?;
    let mut head = vec![TCP];
    head.extend_from_slice(&port.to_be_bytes());
    send.write_all(&head).await?;
    let mut ok = [0u8; 1];
    recv.read_exact(&mut ok).await?;
    match ok[0] {
        0 => {}
        1 => bail!("{name} hasn't forwarded port {port} (run `hp2p forward {port}` there)"),
        _ => bail!("nothing is listening on port {port} on {name}"),
    }
    pipe(tcp, send, recv).await;
    Ok(())
}

/// `--allow a,b` as grants: None for all.
fn grants_arg(req: &Value) -> Option<Vec<String>> {
    let a = str_arg(req, "allow")?;
    if a == "all" || a == "*" {
        return None;
    }
    Some(a.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect())
}

async fn pair(d: D, req: &Value, reply: &mut Reply) -> Result<()> {
    let opts = d.opts()?;
    let mut session = match str_arg(req, "code") {
        Some(code) => {
            reply.msg("joining...").await?;
            hp2p::join(opts, code).await?
        }
        None => {
            let base = opts.base();
            let hosting = hp2p::host(opts).await?;
            let code = hosting.code.clone();
            let link = hosting.link();
            let msg = pair_instructions(&qr_text(&link), &base, &code, &link, "It works once, for 10 minutes.");
            reply.send(json!({"msg": format!("{msg}\n\nWaiting for the other device..."), "code": code, "link": link})).await?;
            hosting.wait().await?
        }
    };
    if let Some(g) = grants_arg(req) {
        session.set_grants(Some(g));
    }
    let (route, _) = session.current_route();
    let name = add_paired_in(&d, session, str_arg(req, "name"), group_arg(req)?.as_deref())?;
    reply.send(json!({"msg": format!("paired with {name} (now on {route}); it reconnects by itself from now on"), "peer": name})).await
}

/// Keep a device that just paired: name it, save it and keep it connected.
fn add_paired(d: &D, session: Session, want: Option<&str>) -> Result<String> {
    add_paired_with(d, session, want, true, None)
}

/// As [`add_paired`], for the device group `group` (None: the default one).
fn add_paired_in(d: &D, session: Session, want: Option<&str>, group: Option<&str>) -> Result<String> {
    add_paired_with(d, session, want, true, group)
}

/// As [`add_paired`]; with `keep` false the pairing lives in memory only (a visit).
fn add_paired_with(d: &D, session: Session, want: Option<&str>, keep: bool, group: Option<&str>) -> Result<String> {
    let record = session.pair_record();
    let name = {
        let mut peers = d.peers.lock().unwrap();
        let want = want.map(String::from).unwrap_or_else(|| {
            if record.peer_is_browser { format!("browser-{}", &record.peer[..6]) } else { format!("peer-{}", &record.peer[..6]) }
        });
        let name = unique_name(&peers, &want);
        peers.insert(name.clone(), PeerFile { name: name.clone(), hostname: None, record: record.clone(), member: None, group: false, group_name: group.filter(|g| *g != DEFAULT_GROUP).map(String::from) });
        name
    };
    if keep {
        d.save_peer(&name)?;
    }
    d.node.add_session(&name, session);
    Ok(name)
}

fn qr_text(link: &str) -> String {
    qrcode::QrCode::new(link.as_bytes())
        .map(|q| q.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build())
        .unwrap_or_default()
}

// ---------- security keys ----------

fn key_path() -> PathBuf {
    home().join("key.json")
}

fn load_key() -> Option<KeyIdentity> {
    std::fs::read(key_path()).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// Visits (a browser that touched the key once) are forgotten after this long offline.
const VISIT_GONE: Duration = Duration::from_secs(600);

/// (Re)open the lobby of this device's key enrollment, if it has one.
fn start_key_lobby(d: &D) {
    if let Some(h) = d.key_lobby.lock().unwrap().take() {
        h.abort();
    }
    let Some(id) = d.key.lock().unwrap().clone() else { return };
    let h = tokio::spawn(serve_key(d.clone(), id));
    *d.key_lobby.lock().unwrap() = Some(h);
}

/// Answer knocks from other key holders until the enrollment ends.
async fn serve_key(d: D, id: KeyIdentity) {
    let Ok(opts) = d.opts() else { return };
    let Ok(mut lobby) = hp2p::key::lobby(&opts, &id) else { return };
    loop {
        let knock = match lobby.next().await {
            Ok(k) => k,
            Err(e) => {
                d.emit(json!({"event": "key_lobby_closed", "why": format!("{e:#}")}));
                return;
            }
        };
        let (d, opts, id) = (d.clone(), opts.clone(), id.clone());
        tokio::spawn(async move {
            match Box::pin(hp2p::key::answer(&opts, &id, &knock)).await {
                Ok(s) => {
                    // An enrolled device says which it is: name the pairing after it.
                    let mut want = None;
                    if let Some(from) = &knock.from
                        && let Ok(list) = hp2p::key::devices(&opts, &id).await
                    {
                        want = list.into_iter().find(|x| &x.id == from).and_then(|x| x.name);
                    }
                    let (route, _) = s.current_route();
                    let keep = !knock.temp;
                    match add_paired_with(&d, s, want.as_deref(), keep, None) {
                        Ok(name) => {
                            d.emit(json!({"event": "paired", "peer": name, "via": "key", "visit": !keep, "route": route}));
                            if !keep {
                                tokio::spawn(forget_visit_later(d.clone(), name));
                            }
                        }
                        Err(e) => d.emit(json!({"event": "key_error", "error": format!("{e:#}")})),
                    }
                }
                Err(e) => {
                    d.report("key.answer", "pairing", &e);
                    d.emit(json!({"event": "key_failed", "error": format!("{e:#}")}));
                }
            }
        });
    }
}

/// A visit is kept in memory only, and dropped once it has been gone a while.
async fn forget_visit_later(d: D, name: String) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let Some(info) = d.node.info(&name) else { return };
        if info.state != hp2p::PeerState::Connected && info.since >= VISIT_GONE {
            d.peers.lock().unwrap().remove(&name);
            d.node.remove(&name);
            d.emit(json!({"event": "visit_ended", "peer": name}));
            return;
        }
    }
}

/// The key identity a request means: the PRF output the client sent (it touched the key),
/// else this device's enrollment.
fn key_identity(d: &D, req: &Value) -> Result<KeyIdentity> {
    if let (Some(prf), Some(rp)) = (str_arg(req, "prf"), str_arg(req, "rp")) {
        let bytes = hex::decode(prf).context("bad key secret")?;
        let worker = d.opts()?.base();
        let mut id = KeyIdentity::from_prf(&worker, rp, &bytes)?;
        // The same key as the enrollment: keep its device id.
        if let Some(cur) = d.key.lock().unwrap().clone()
            && cur.group() == id.group()
        {
            id = cur;
        }
        return Ok(id);
    }
    d.key.lock().unwrap().clone().ok_or_else(|| anyhow!("usage: this device isn't enrolled with a security key (`hp2p key enroll`)"))
}

/// Peers paired through the key, by the key device each one is.
fn key_peers(d: &D) -> HashMap<String, String> {
    d.peers
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(n, p)| Some((p.record.key_device.clone()?, n.clone())))
        .collect()
}

async fn key_status(d: &D, reply: &mut Reply) -> Result<()> {
    let Some(id) = d.key.lock().unwrap().clone() else {
        return reply.send(json!({"text": "not enrolled with a security key (`hp2p key enroll`)", "enrolled": false})).await;
    };
    reply
        .send(json!({"text": format!("enrolled with a security key as \"{}\" (site {})", id.name.clone().unwrap_or_default(), id.rp_id),
            "enrolled": true, "rp": id.rp_id, "name": id.name, "device": id.device, "group": id.group()}))
        .await
}

async fn key_enroll(d: D, req: &Value, reply: &mut Reply) -> Result<()> {
    if str_arg(req, "prf").is_none() {
        bail!("usage: hp2p key enroll (touch the key when it asks)");
    }
    let mut id = key_identity(&d, req)?;
    let name = str_arg(req, "name").map(String::from).unwrap_or_else(hostname);
    id.enroll(&name, grants_arg(req));
    write_private(&key_path(), &serde_json::to_vec_pretty(&id)?)?;
    *d.key.lock().unwrap() = Some(id.clone());
    start_key_lobby(&d);
    reply.msg(format!("enrolled as \"{name}\": any device you touch this key on can pair with this one now")).await?;
    // Pair with the key's other devices that are online now.
    let opts = d.opts()?;
    let paired = key_peers(&d);
    let list = hp2p::key::devices(&opts, &id).await.unwrap_or_default();
    for dev in list.iter().filter(|x| x.online && x.app.is_none() && Some(&x.id) != id.device.as_ref() && !paired.contains_key(&x.id)) {
        let label = dev.name.clone().unwrap_or_else(|| dev.id.clone());
        match Box::pin(hp2p::key::connect(opts.clone(), &id, &dev.id, false)).await {
            Ok(s) => {
                let n = add_paired(&d, s, Some(&label))?;
                reply.msg(format!("paired with {n}")).await?;
            }
            Err(e) => reply.msg(format!("couldn't pair with {label}: {e:#}")).await?,
        }
    }
    Ok(())
}

async fn key_devices(d: &D, req: &Value, reply: &mut Reply) -> Result<()> {
    let id = key_identity(d, req)?;
    let list = hp2p::key::devices(&d.opts()?, &id).await?;
    let paired = key_peers(d);
    if list.is_empty() {
        return reply.send(json!({"msg": "no devices have enrolled with this key yet (`hp2p key enroll` on one)", "devices": []})).await;
    }
    let lines: Vec<String> = list
        .iter()
        .map(|x| {
            let me = id.device.as_ref() == Some(&x.id);
            format!(
                "  {:<24} {}{}{}{}",
                x.name.clone().unwrap_or_else(|| "(unreadable name)".into()),
                x.app.as_ref().map(|a| format!("[{a}] ")).unwrap_or_default(),
                if x.online { "online" } else { "offline" },
                if me { ", this device" } else { "" },
                paired.get(&x.id).map(|n| format!(", paired as {n}")).unwrap_or_default()
            )
        })
        .collect();
    reply.send(json!({"msg": format!("devices enrolled with this key:\n{}", lines.join("\n")), "devices": list})).await
}

async fn key_connect(d: &D, req: &Value, reply: &mut Reply) -> Result<()> {
    let id = key_identity(d, req)?;
    let opts = d.opts()?;
    let list = hp2p::key::devices(&opts, &id).await?;
    let paired = key_peers(d);
    let want = str_arg(req, "target");
    let targets: Vec<_> = list
        .into_iter()
        .filter(|x| id.device.as_ref() != Some(&x.id))
        .filter(|x| match want {
            Some(w) => x.name.as_deref() == Some(w) || (w.len() >= 4 && x.id.starts_with(w)),
            // Devices of other apps (a remote browser's host) speak their own protocol.
            None => x.online && !paired.contains_key(&x.id) && x.app.is_none(),
        })
        .collect();
    if targets.is_empty() {
        return match want {
            Some(w) => bail!("no device called {w} has enrolled with this key (`hp2p key` lists them)"),
            None => reply.msg("nothing new to pair with: every online device of this key is paired already").await,
        };
    }
    for dev in targets {
        let label = dev.name.clone().unwrap_or_else(|| dev.id.clone());
        if let Some(n) = paired.get(&dev.id) {
            reply.msg(format!("{label} is paired already, as {n}")).await?;
            continue;
        }
        reply.msg(format!("pairing with {label}...")).await?;
        match Box::pin(hp2p::key::connect(opts.clone(), &id, &dev.id, false)).await {
            Ok(s) => {
                let (route, _) = s.current_route();
                let n = add_paired(d, s, Some(&label))?;
                reply.msg(format!("paired with {n} (now on {route}); it reconnects by itself from now on")).await?;
            }
            Err(e) => reply.msg(format!("couldn't pair with {label}: {e:#}")).await?,
        }
    }
    Ok(())
}

async fn key_leave(d: &D, reply: &mut Reply) -> Result<()> {
    let Some(id) = d.key.lock().unwrap().take() else {
        return reply.msg("this device isn't enrolled with a security key").await;
    };
    if let Some(h) = d.key_lobby.lock().unwrap().take() {
        h.abort();
    }
    let _ = std::fs::remove_file(key_path());
    if let Some(dev) = &id.device {
        let _ = hp2p::key::forget(&d.opts()?, &id, dev).await;
    }
    reply.msg("left: other devices can't pair with this one through the key any more (pairings already made stay; `hp2p unpair` ends them)").await
}

/// The relying party for the key: `--rp`, else the enrollment's, else the Worker's.
async fn key_rp(args: &[String]) -> Result<String> {
    if let Some(rp) = opt(args, "--rp") {
        return Ok(rp);
    }
    if let Ok(out) = request(json!({"cmd": "key_status"}), true).await
        && let Some(rp) = out.iter().find_map(|v| v["rp"].as_str().map(String::from))
    {
        return Ok(rp);
    }
    let cfg = Config::load();
    let worker = if cfg.worker.is_empty() { DEFAULT_WORKER.to_string() } else { cfg.worker };
    hp2p::key::rp_id(&Options::new(worker)).await
}

/// Ask the security key for hp2p's secret (its PIN, then a touch). Offers to make the
/// credential when the key has none.
fn touch_key(rp: &str) -> Result<String> {
    if let Ok(h) = std::env::var("HP2P_INSECURE_TEST_PRF") {
        eprintln!("hp2p: using HP2P_INSECURE_TEST_PRF instead of a security key (tests only)");
        return Ok(h);
    }
    eprintln!("Security key: enter its PIN if asked, then touch it when it blinks.");
    match hp2p::key::fido2::derive(rp) {
        Ok(s) => Ok(hex::encode(s)),
        Err(e) if format!("{e:#}").contains("no hp2p credential") => {
            eprint!("This key has no hp2p credential for {rp} yet. Make one now? [y/N] ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            if !line.trim().eq_ignore_ascii_case("y") {
                bail!("usage: no credential made; `hp2p key setup` makes one");
            }
            eprintln!("Making it: PIN, then touch. Then once more to read the secret.");
            hp2p::key::fido2::create(rp)?;
            Ok(hex::encode(hp2p::key::fido2::derive(rp)?))
        }
        Err(e) => Err(e),
    }
}

async fn key_client(args: &[String], pos: &[String]) -> Result<()> {
    let sub = pos.first().map(String::as_str).unwrap_or("");
    match sub {
        "" | "status" => {
            let out = request(json!({"cmd": "key_status"}), true).await?;
            for v in &out {
                if let Some(t) = v["text"].as_str() {
                    println!("{t}");
                }
            }
            if out.iter().any(|v| v["enrolled"] == json!(true)) {
                request(json!({"cmd": "key_devices"}), true).await?;
            }
        }
        "setup" => {
            let rp = key_rp(args).await?;
            if std::env::var("HP2P_INSECURE_TEST_PRF").is_err() {
                eprintln!("Checking the key for an hp2p credential for {rp} first: PIN, then touch.");
                if hp2p::key::fido2::has_credential(&rp)? {
                    println!("This key is set up for {rp} already. (Making another would change its secret and cut off every enrolled device.)");
                    return Ok(());
                }
                eprintln!("Making it: PIN, then touch.");
                hp2p::key::fido2::create(&rp)?;
            }
            println!("Set up for {rp}. Next: `hp2p key enroll` on each device you want to reach.");
        }
        "enroll" => {
            let rp = key_rp(args).await?;
            let prf = touch_key(&rp)?;
            request(json!({"cmd": "key_enroll", "prf": prf, "rp": rp, "name": opt(args, "--name"), "allow": opt(args, "--allow")}), true)
                .await?;
        }
        "devices" | "list" | "connect" => {
            let enrolled = request(json!({"cmd": "key_status"}), true).await?.iter().any(|v| v["enrolled"] == json!(true));
            let mut req = json!({"cmd": if sub == "connect" { "key_connect" } else { "key_devices" }, "target": pos.get(1)});
            if !enrolled || flag(args, "--touch") {
                let rp = key_rp(args).await?;
                req["prf"] = json!(touch_key(&rp)?);
                req["rp"] = json!(rp);
            }
            request(req, true).await?;
        }
        "leave" => {
            request(json!({"cmd": "key_leave"}), true).await?;
        }
        s => bail!("usage: hp2p key [enroll|connect|devices|setup|leave], not {s}"),
    }
    Ok(())
}

// ---------- device groups ----------

use hp2p::group::{self, Local, Membership, Outcome, RootKey};

/// The group a command or a pairing means when it names none.
const DEFAULT_GROUP: &str = "default";

/// Where a group lives: the default one in the state directory itself (as before named
/// groups existed), a named one in groups/NAME/.
fn group_dir(name: &str) -> PathBuf {
    if name == DEFAULT_GROUP { home() } else { home().join("groups").join(name) }
}

/// A group name from `--group`: short, and safe as a directory name.
fn check_group_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        bail!("a group name is 1 to 32 letters, digits, - or _, not {name:?}");
    }
    Ok(())
}

/// The `group` of a request, checked; None when it names none.
fn group_arg(req: &Value) -> Result<Option<String>> {
    match str_arg(req, "group") {
        Some(g) => {
            check_group_name(g)?;
            Ok(Some(g.to_string()))
        }
        None => Ok(None),
    }
}

/// One of this device's groups, and its lobby.
struct GroupSlot {
    name: String,
    here: Mutex<GroupHere>,
    lobby: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

type G = Arc<GroupSlot>;

fn group_slot(name: &str) -> Result<G> {
    Ok(Arc::new(GroupSlot { name: name.to_string(), here: Mutex::new(GroupHere::load(group_dir(name))?), lobby: Mutex::new(None) }))
}

/// The default group, and every named group with a membership on disk.
fn load_groups() -> Result<BTreeMap<String, G>> {
    let mut out = BTreeMap::new();
    out.insert(DEFAULT_GROUP.to_string(), group_slot(DEFAULT_GROUP)?);
    if let Ok(rd) = std::fs::read_dir(home().join("groups")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if check_group_name(&name).is_ok() && name != DEFAULT_GROUP && e.path().join("group.json").exists() {
                out.insert(name.clone(), group_slot(&name)?);
            }
        }
    }
    Ok(out)
}

impl Daemon {
    fn all_groups(&self) -> Vec<G> {
        self.groups.lock().unwrap().values().cloned().collect()
    }
    fn group_get(&self, name: &str) -> Option<G> {
        self.groups.lock().unwrap().get(name).cloned()
    }
    /// The group by name, set up (empty) if this device has none by that name yet.
    fn group_ensure(&self, name: &str) -> Result<G> {
        check_group_name(name)?;
        let mut all = self.groups.lock().unwrap();
        if let Some(g) = all.get(name) {
            return Ok(g.clone());
        }
        let g = group_slot(name)?;
        all.insert(name.to_string(), g.clone());
        Ok(g)
    }
}

/// This device's side of one group: its group key (kept across groups, so certs can name
/// it), its group if any, and the roots it holds (key files, 0600).
struct GroupHere {
    dir: PathBuf,
    key: iroh::SecretKey,
    membership: Option<Membership>,
    roots: Vec<RootKey>,
}

impl GroupHere {
    fn group_path(&self) -> PathBuf {
        self.dir.join("group.json")
    }
    fn member_key_path(&self) -> PathBuf {
        self.dir.join("member.key")
    }
    fn roots_dir(&self) -> PathBuf {
        self.dir.join("roots")
    }

    /// A key that's new is written only when the group is (`save`), so a name typed by
    /// mistake leaves nothing behind.
    fn load(dir: PathBuf) -> Result<Self> {
        let mut g = Self { dir, key: iroh::SecretKey::generate(), membership: None, roots: Vec::new() };
        match std::fs::read_to_string(g.member_key_path()).ok().and_then(|s| hex::decode(s.trim()).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
            Some(b) => g.key = iroh::SecretKey::from_bytes(&b),
            None => g.save_key()?,
        }
        g.membership = std::fs::read(g.group_path()).ok().and_then(|b| serde_json::from_slice::<Membership>(&b).ok());
        if let Ok(rd) = std::fs::read_dir(g.roots_dir()) {
            for e in rd.flatten() {
                if e.path().extension().and_then(|x| x.to_str()) == Some("key")
                    && let Some(r) = std::fs::read_to_string(e.path()).ok().and_then(|s| RootKey::from_hex(&s).ok())
                {
                    g.roots.push(r);
                }
            }
        }
        Ok(g)
    }

    /// The default group's key is kept whatever happens (as before named groups existed);
    /// a named group's only with the group.
    fn save_key(&self) -> Result<()> {
        if self.dir == home() || self.membership.is_some() {
            write_private(&self.member_key_path(), hex::encode(self.key.to_bytes()).as_bytes())?;
        }
        Ok(())
    }

    fn save(&self) -> Result<()> {
        match &self.membership {
            Some(m) => {
                if !self.member_key_path().exists() {
                    self.save_key()?;
                }
                write_private(&self.group_path(), &serde_json::to_vec_pretty(m)?)?
            }
            None => {
                let _ = std::fs::remove_file(self.group_path());
            }
        }
        let keep: Vec<String> = self.roots.iter().map(|r| format!("{}.key", r.public().id())).collect();
        for r in &self.roots {
            let p = self.roots_dir().join(format!("{}.key", r.public().id()));
            if !p.exists() {
                write_private(&p, r.to_hex().as_bytes())?;
            }
        }
        if let Ok(rd) = std::fs::read_dir(self.roots_dir()) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.ends_with(".key") && !keep.contains(&n) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Ok(())
    }

    /// Roots held here that are on the group's current list.
    fn signers(&self) -> Vec<RootKey> {
        let Some(st) = self.membership.as_ref().and_then(|m| m.state().ok()) else { return vec![] };
        self.roots.iter().filter(|r| st.is_root(&r.public().id())).cloned().collect()
    }
}

/// What this device brings to a group hello now.
fn group_local(d: &D, gs: &G) -> Local {
    let (no_groups, worker) = {
        let c = d.cfg.lock().unwrap();
        (c.no_groups, if c.worker.is_empty() { DEFAULT_WORKER.to_string() } else { c.worker.clone() })
    };
    let g = gs.here.lock().unwrap();
    Local {
        membership: g.membership.clone(),
        key: g.key.clone(),
        name: hostname(),
        browser: false,
        roots: g.roots.clone(),
        auto: !no_groups,
        wants: !no_groups,
        worker,
    }
}

/// Take what a hello (or the Worker) taught `after` into this device's group. Returns
/// (joined a group just now, anything changed).
fn group_adopt(gs: &G, after: Local) -> (bool, bool) {
    let mut g = gs.here.lock().unwrap();
    let had = g.membership.is_some();
    let was_certified = g.membership.as_ref().is_some_and(|m| m.certified());
    let mut changed = false;
    match (g.membership.as_mut(), after.membership) {
        (Some(cur), Some(new)) if cur.group() == new.group() => changed = cur.merge(&new.bundle).unwrap_or(false),
        (None, Some(new)) => {
            g.membership = Some(new);
            changed = true;
        }
        _ => {}
    }
    // Only roots on the current list: a hello that started before a root retired still
    // carries it, and must not bring its key file back.
    let roster = g.membership.as_ref().and_then(|m| m.state().ok());
    for r in after.roots {
        if roster.as_ref().is_some_and(|st| st.is_root(&r.public().id())) && !g.roots.iter().any(|x| x.public() == r.public()) {
            g.roots.push(r);
            changed = true;
        }
    }
    if changed && let Err(e) = g.save() {
        eprintln!("saving the group: {e:#}");
    }
    // "Joined" also when a pending member got its cert: its lobby opens now.
    let certified = g.membership.as_ref().is_some_and(|m| m.certified());
    ((!had && g.membership.is_some()) || (!was_certified && certified), changed)
}

/// After a change: keep the Worker's copy current and drop devices that are out.
fn group_changed(d: &D, gs: &G, joined: bool) {
    if joined {
        start_group(d, gs);
    }
    group_enforce(d, gs);
    tokio::spawn(group_push(d.clone(), gs.clone()));
    // Tell the devices connected now: each merges and passes it on if it learned something,
    // so news crosses the group in one round without waiting for reconnects.
    for p in d.node.peers() {
        if p.session.is_some() && d.peers.lock().unwrap().get(&p.name).is_some_and(|f| f.in_group() == gs.name) {
            tokio::spawn(group_hello(d.clone(), p.name, None));
        }
    }
}

/// Forget a pairing, here and on disk.
fn drop_peer(d: &D, name: &str) {
    {
        let mut peers = d.peers.lock().unwrap();
        peers.remove(name);
        let _ = std::fs::remove_file(home().join("peers").join(format!("{name}.json")));
    }
    d.node.remove(name);
}

/// Drop pairings with revoked devices, and group connections to devices no longer
/// members. Leave the group if this device was revoked.
fn group_enforce(d: &D, gs: &G) {
    let Some(m) = gs.here.lock().unwrap().membership.clone() else { return };
    let Ok(st) = m.state() else { return };
    if st.revoked.contains_key(&m.me().to_string()) {
        d.emit(json!({"event": "group_revoked", "group": st.group, "name": gs.name}));
        // Its members won't answer any more: forget every pairing with them.
        let gone: Vec<String> = d.peers.lock().unwrap().iter().filter(|(_, p)| p.in_group() == gs.name && p.member.as_ref().is_some_and(|k| st.members.contains_key(k))).map(|(n, _)| n.clone()).collect();
        for n in gone {
            drop_peer(d, &n);
        }
        leave_group_here(d, gs);
        return;
    }
    let out: Vec<String> = d
        .peers
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, p)| p.in_group() == gs.name)
        .filter(|(_, p)| match &p.member {
            Some(mem) => st.revoked.contains_key(mem) || (p.group && !st.members.contains_key(mem)),
            None => false,
        })
        .map(|(n, _)| n.clone())
        .collect();
    for n in out {
        // Connected: one last hello first, so it learns it's out, then drop it (the hello
        // ends in NotMember, which drops it). Otherwise drop it now.
        if d.node.info(&n).is_some_and(|p| p.session.is_some()) {
            let d = d.clone();
            tokio::spawn(async move {
                // A page answers hellos only as it connects: don't wait long for one.
                let _ = tokio::time::timeout(Duration::from_secs(4), group_hello(d.clone(), n.clone(), None)).await;
                if d.peers.lock().unwrap().contains_key(&n) {
                    drop_peer(&d, &n);
                    d.emit(json!({"event": "group_dropped", "peer": n}));
                }
            });
        } else {
            drop_peer(d, &n);
            d.emit(json!({"event": "group_dropped", "peer": n}));
        }
    }
}

/// Stop being in the group here: close its lobby and drop its group connections.
fn leave_group_here(d: &D, gs: &G) {
    if let Some(h) = gs.lobby.lock().unwrap().take() {
        h.abort();
    }
    {
        let mut g = gs.here.lock().unwrap();
        g.membership = None;
        g.roots.clear();
        // A new group key, so a later group (or this one again) can let it in: a revoked
        // key stays out for good.
        g.key = iroh::SecretKey::generate();
        let _ = g.save_key();
        let _ = g.save();
    }
    let gone: Vec<String> = d.peers.lock().unwrap().iter().filter(|(_, p)| p.group && p.in_group() == gs.name).map(|(n, _)| n.clone()).collect();
    for n in gone {
        drop_peer(d, &n);
    }
    // A named group leaves nothing behind; the default one is always there.
    if gs.name != DEFAULT_GROUP {
        d.groups.lock().unwrap().remove(&gs.name);
        let _ = std::fs::remove_dir_all(group_dir(&gs.name));
    }
}

/// Merge the Worker's copy of the group and give it this device's.
async fn group_push(d: D, gs: G) {
    let Ok(opts) = d.opts() else { return };
    let Some(mut m) = gs.here.lock().unwrap().membership.clone() else { return };
    if let Err(e) = group::store_state(&opts, &mut m).await {
        tracing::info!("group state: {e:#}");
    }
    let mut local = group_local(&d, &gs);
    local.membership = Some(m);
    let (_, changed) = group_adopt(&gs, local);
    if changed {
        group_enforce(&d, &gs);
    }
}

/// Swap group hellos with a connected peer: on every connection, so revocations reach
/// everyone and a device that pairs is signed into the group.
async fn group_hello(d: D, peer: String, stream: Option<(SendStream, RecvStream)>) {
    let Some(info) = d.node.info(&peer) else { return };
    let Some(sess) = info.session.clone() else { return };
    // A browser visiting through a security key keeps nothing: no group for it.
    if info.record.key_device.as_deref() == Some(hp2p::key::VISITOR) {
        return;
    }
    let (is_group, pinned, gname) = match d.peers.lock().unwrap().get(&peer) {
        Some(p) => (p.group, p.member.clone(), p.in_group().to_string()),
        None => return,
    };
    let Ok(gs) = d.group_ensure(&gname) else { return };
    let (mut send, mut recv) = match stream {
        Some(s) => s,
        None => match d.node.open(&peer, group::PROTO).await {
            Ok(s) => s,
            Err(_) => return,
        },
    };
    let mut local = group_local(&d, &gs);
    let r = tokio::time::timeout(group::HELLO_WAIT, group::exchange(&mut send, &mut recv, &mut local, is_group.then_some(sess.peer))).await;
    let _ = send.finish();
    let (outcome, theirs) = match r {
        Err(_) => return,
        Ok(Err(e)) if group::is_not_member(&e) => {
            d.emit(json!({"event": "group_dropped", "peer": peer, "why": format!("{e:#}")}));
            // Give our hello (with the revocation in it) time to arrive before the
            // connection closes, so a revoked device learns it at once.
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop_peer(&d, &peer);
            return;
        }
        // An older hp2p doesn't know groups: the pairing simply stays as it is.
        Ok(Err(e)) => {
            tracing::info!("group hello with {peer}: {e:#}");
            return;
        }
        Ok(Ok(x)) => x,
    };
    match &pinned {
        None => {
            if let Some(f) = d.peers.lock().unwrap().get_mut(&peer) {
                f.member = Some(theirs.member.clone());
            }
            let _ = d.save_peer(&peer);
        }
        Some(p) if *p != theirs.member => {
            d.emit(json!({"event": "group_key_changed", "peer": peer}));
        }
        _ => {}
    }
    let (joined, changed) = group_adopt(&gs, local);
    match &outcome {
        Outcome::Nothing | Outcome::Synced { changed: false } => {}
        o => d.emit(json!({"event": "group", "peer": peer, "outcome": format!("{o:?}").split([' ', '{']).next().unwrap_or(""), "group": gs.here.lock().unwrap().membership.as_ref().map(|m| m.group()), "name": gs.name})),
    }
    if joined || changed {
        group_changed(&d, &gs, joined);
    }
}

/// (Re)start this device's group lobby and member sync, if it is in a group.
fn start_group(d: &D, gs: &G) {
    if let Some(h) = gs.lobby.lock().unwrap().take() {
        h.abort();
    }
    if gs.here.lock().unwrap().membership.is_none() {
        return;
    }
    let h = tokio::spawn(serve_group(d.clone(), gs.clone()));
    *gs.lobby.lock().unwrap() = Some(h);
}

/// How often a member looks for members it hasn't connected to, and syncs with the Worker.
const GROUP_SYNC_EVERY: Duration = Duration::from_secs(300);

async fn serve_group(d: D, gs: G) {
    let Ok(opts) = d.opts() else { return };
    let Some(m) = gs.here.lock().unwrap().membership.clone() else { return };
    // A pending member keeps no lobby: nobody can connect to it through the group yet.
    let certified = m.certified();
    let lobby = {
        let (d, gs, opts) = (d.clone(), gs.clone(), opts.clone());
        async move {
            if !certified {
                return;
            }
            let Ok(mut lobby) = group::lobby(&opts, &m) else { return };
            loop {
                let knock = match lobby.next().await {
                    Ok(k) => k,
                    Err(e) => {
                        d.emit(json!({"event": "group_lobby_closed", "name": gs.name, "why": format!("{e:#}")}));
                        return;
                    }
                };
                let (d, gs, opts) = (d.clone(), gs.clone(), opts.clone());
                tokio::spawn(async move {
                    let mut local = group_local(&d, &gs);
                    match Box::pin(group::answer(&opts, &mut local, &knock)).await {
                        Ok((s, _, theirs)) => add_group_peer(&d, &gs, s, local, &theirs),
                        Err(e) => d.emit(json!({"event": "group_refused", "error": format!("{e:#}")})),
                    }
                });
            }
        }
    };
    let sync = {
        let (d, gs) = (d.clone(), gs.clone());
        async move {
            let mut first = true;
            loop {
                group_push(d.clone(), gs.clone()).await;
                group_dial(&d, &gs, first).await;
                first = false;
                tokio::time::sleep(GROUP_SYNC_EVERY).await;
            }
        }
    };
    tokio::join!(lobby, sync);
}

/// Keep a group connection: name it after the member, replace an older one to it.
fn add_group_peer(d: &D, gs: &G, s: Session, local: Local, theirs: &group::Hello) {
    let (joined, changed) = group_adopt(gs, local);
    let old: Vec<String> = d.peers.lock().unwrap().iter().filter(|(_, p)| p.member.as_deref() == Some(&theirs.member)).map(|(n, _)| n.clone()).collect();
    for n in old {
        drop_peer(d, &n);
    }
    match add_paired_with(d, s, Some(&theirs.name), true, Some(&gs.name)) {
        Ok(name) => {
            if let Some(f) = d.peers.lock().unwrap().get_mut(&name) {
                f.member = Some(theirs.member.clone());
                f.group = true;
            }
            let _ = d.save_peer(&name);
            d.emit(json!({"event": "paired", "peer": name, "via": "group", "group": gs.name}));
        }
        Err(e) => d.emit(json!({"event": "group_error", "error": format!("{e:#}")})),
    }
    if joined || changed {
        group_changed(d, gs, joined);
    }
}

/// Connect to the group's online members this device has no pairing with. Normally the
/// lower id dials, so two members don't dial each other at once; `all` (just joined)
/// dials every one.
async fn group_dial(d: &D, gs: &G, all: bool) {
    let Ok(opts) = d.opts() else { return };
    let Some(m) = gs.here.lock().unwrap().membership.clone() else { return };
    if !m.certified() {
        return;
    }
    let me = group::device_id(&m.me().to_string());
    let Ok(list) = group::devices(&opts, &m).await else { return };
    for dev in list.into_iter().filter(|x| x.online && x.app.is_none() && x.id != me && (all || me < x.id)) {
        let known = d.peers.lock().unwrap().values().any(|p| p.in_group() == gs.name && p.member.as_deref().is_some_and(|k| group::device_id(k) == dev.id));
        if known {
            continue;
        }
        let mut local = group_local(d, gs);
        match Box::pin(group::connect(opts.clone(), &mut local, &dev.id)).await {
            Ok((s, _, theirs)) => add_group_peer(d, gs, s, local, &theirs),
            Err(e) => d.emit(json!({"event": "group_connect_failed", "device": dev.name, "error": format!("{e:#}")})),
        }
    }
}

/// The root to sign with: one held here (not `except`), else the security key the client
/// touched (`signer_prf`).
fn group_signer(gs: &G, req: &Value, except: &[String]) -> Result<RootKey> {
    if let Some(prf) = str_arg(req, "signer_prf") {
        let r = RootKey::from_prf(&hex::decode(prf).context("bad key secret")?)?;
        let st = gs.here.lock().unwrap().membership.as_ref().ok_or_else(|| anyhow!("this device isn't in a group"))?.state()?;
        if !st.is_root(&r.public().id()) {
            bail!("that security key isn't a root of this group (`hp2p group` lists them)");
        }
        return Ok(r);
    }
    gs.here
        .lock()
        .unwrap()
        .signers()
        .into_iter()
        .find(|r| !except.contains(&r.public().id()))
        .ok_or_else(|| anyhow!("no root here to sign with: touch a security key that is one (the command asks when it needs to)"))
}

/// Run `f` on this device's group, then save it and pass the news on.
fn group_edit(d: &D, gs: &G, f: impl FnOnce(&mut GroupHere) -> Result<()>) -> Result<()> {
    {
        let mut g = gs.here.lock().unwrap();
        if g.membership.is_none() {
            bail!("this device isn't in a group yet: pair it with another device, or `hp2p group create`");
        }
        f(&mut g)?;
        g.save()?;
    }
    group_changed(d, gs, false);
    Ok(())
}

/// A member key from a peer name, "me", a member's name in the group or the start of its key.
fn group_member(d: &D, gs: &G, who: &str) -> Result<(String, String, bool)> {
    let g = gs.here.lock().unwrap();
    let m = g.membership.as_ref().ok_or_else(|| anyhow!("this device isn't in a group"))?;
    if who == "me" {
        return Ok((m.me().to_string(), m.name.clone(), false));
    }
    drop(g);
    // A pairing by that name, if it's one of this group's (a pairing's group key is the
    // one it has in its own group).
    if let Ok(name) = d.resolve(who)
        && let Some(p) = d.peers.lock().unwrap().get(&name).filter(|p| p.in_group() == gs.name).cloned()
    {
        let mem = p.member.ok_or_else(|| anyhow!("{name} hasn't said its group key yet (it does when it next connects)"))?;
        return Ok((mem, p.hostname.unwrap_or(name), p.record.peer_is_browser));
    }
    let st = gs.here.lock().unwrap().membership.as_ref().unwrap().state()?;
    let hits: Vec<_> = st.members.values().filter(|c| c.name == who || (who.len() >= 6 && c.member.starts_with(who))).collect();
    match hits.as_slice() {
        [c] => Ok((c.member.clone(), c.name.clone(), c.browser)),
        [] => bail!("no device {who} here or in the group (`hp2p group` lists them)"),
        _ => bail!("{who} matches more than one device; use the start of its key"),
    }
}

async fn group_cmd(d: D, req: &Value, reply: &mut Reply) -> Result<()> {
    let sub = str_arg(req, "sub").unwrap_or("status");
    let gname = group_arg(req)?.unwrap_or_else(|| DEFAULT_GROUP.to_string());
    // `create` makes a named group; every other command needs one that's here already.
    let gs = match d.group_get(&gname) {
        Some(g) => g,
        None if sub == "create" => d.group_ensure(&gname)?,
        None if matches!(sub, "off" | "on") => d.group_ensure(DEFAULT_GROUP)?,
        None if sub == "status_quiet" => return reply.send(json!({"local_roots": [], "roots": []})).await,
        None => bail!("no group {gname} here (`hp2p group list` lists them; `hp2p group create --group {gname}` makes it)"),
    };
    match sub {
        "status" => group_status(&d, &gs, reply).await,
        "list" => group_list(&d, reply).await,
        "status_quiet" => {
            let v = {
                let g = gs.here.lock().unwrap();
                let roots = g.membership.as_ref().and_then(|m| m.state().ok()).map(|st| st.roster.roots).unwrap_or_default();
                let held: Vec<String> = g.signers().iter().map(|r| r.public().id()).collect();
                json!({"local_roots": held, "roots": roots.iter().map(|r| json!({"id": r.key.id(), "label": r.label, "kind": r.kind})).collect::<Vec<_>>()})
            };
            reply.send(v).await
        }
        "create" => {
            let already = gs.here.lock().unwrap().membership.is_some();
            if already {
                bail!("this device is in a group already");
            }
            {
                let mut g = gs.here.lock().unwrap();
                let root = RootKey::generate();
                let worker = d.opts()?.base();
                let label = format!("{} key file", hostname());
                g.membership = Some(Membership::create(&worker, &hostname(), &g.key, &root, &label, "file", false)?);
                g.roots.push(root);
                g.save()?;
            }
            group_changed(&d, &gs, true);
            reply.msg("made a group with a key file here as its root: devices you pair with join it").await
        }
        "add_root" => {
            let prf = hex::decode(str_arg(req, "prf").ok_or_else(|| anyhow!("touch the key to add"))?).context("bad key secret")?;
            let new = RootKey::from_prf(&prf)?;
            let signer = group_signer(&gs, req, &[])?;
            let label = str_arg(req, "label").unwrap_or("security key").to_string();
            group_edit(&d, &gs, |g| g.membership.as_mut().unwrap().add_root(&signer, new.public(), &label, "security-key"))?;
            reply.msg(format!("added the security key as root {}: it can sign devices in and retire other roots", new.public().id())).await
        }
        "retire" => {
            let which = str_arg(req, "root").ok_or_else(|| anyhow!("usage: hp2p group retire ROOT|file"))?;
            let st = gs.here.lock().unwrap().membership.as_ref().ok_or_else(|| anyhow!("this device isn't in a group"))?.state()?;
            let ids: Vec<String> = if which == "file" {
                st.roster.roots.iter().filter(|r| r.kind == "file").map(|r| r.key.id()).collect()
            } else {
                st.roster.roots.iter().map(|r| r.key.id()).filter(|id| id.starts_with(which)).collect()
            };
            if ids.is_empty() {
                bail!("no root {which} in this group (`hp2p group` lists them)");
            }
            if ids.len() >= st.roster.roots.len() {
                bail!("that would leave the group with no root: add a security key first (`hp2p group add-key`)");
            }
            let signer = group_signer(&gs, req, &ids)?;
            group_edit(&d, &gs, |g| {
                for id in &ids {
                    g.membership.as_mut().unwrap().retire_root(&signer, id)?;
                }
                g.roots.retain(|r| !ids.contains(&r.public().id()));
                Ok(())
            })?;
            reply.msg(format!("retired {}; every member was re-signed by root {}, and the key file is deleted here", ids.join(", "), signer.public().id())).await
        }
        "revoke" => {
            let who = str_arg(req, "who").ok_or_else(|| anyhow!("usage: hp2p group revoke NAME"))?;
            let (member, name, _) = group_member(&d, &gs, who)?;
            if Some(&member) == gs.here.lock().unwrap().membership.as_ref().map(|m| m.me().to_string()).as_ref() {
                bail!("that's this device: use `hp2p group leave`");
            }
            let signer = group_signer(&gs, req, &[])?;
            group_edit(&d, &gs, |g| g.membership.as_mut().unwrap().revoke(&signer, &member))?;
            reply.msg(format!("revoked {name}: every member drops it as soon as it hears (the Worker keeps the list for devices that are offline)")).await
        }
        "admit" => {
            let who = str_arg(req, "who").ok_or_else(|| anyhow!("usage: hp2p group admit NAME|me"))?;
            let (member, name, browser) = group_member(&d, &gs, who)?;
            let signer = group_signer(&gs, req, &[])?;
            group_edit(&d, &gs, |g| g.membership.as_mut().unwrap().admit(&signer, &member, &name, browser))?;
            if who == "me" {
                start_group(&d, &gs);
            }
            reply.msg(format!("signed {name} into the group")).await
        }
        "leave" => {
            let Some(m) = gs.here.lock().unwrap().membership.clone() else {
                return reply.msg("this device isn't in a group").await;
            };
            let id = m.lobby_identity();
            let _ = hp2p::key::forget(&d.opts()?, &id, id.device.as_deref().unwrap_or_default()).await;
            leave_group_here(&d, &gs);
            reply.msg("left the group: its devices no longer reach this one through it (pairings made with a code stay)").await
        }
        "off" | "on" => {
            let off = sub == "off";
            {
                let mut c = d.cfg.lock().unwrap();
                c.no_groups = off;
                c.save()?;
            }
            reply.msg(if off { "this device stays out of groups from now on (a group it's in stays: `hp2p group leave`)" } else { "this device joins and makes groups again" }).await
        }
        s => bail!("usage: hp2p group [list|create|add-key|retire|revoke|admit|leave|off|on] [--group NAME], not {s}"),
    }
}

/// This device's groups, one line each.
async fn group_list(d: &D, reply: &mut Reply) -> Result<()> {
    let mut lines = vec![];
    let mut out = vec![];
    for gs in d.all_groups() {
        let m = gs.here.lock().unwrap().membership.clone();
        let Some(st) = m.as_ref().and_then(|m| m.state().ok()) else {
            continue;
        };
        let pending = !st.members.contains_key(&m.as_ref().unwrap().me().to_string());
        lines.push(format!("{:<16} group {}, {} members{}", gs.name, &st.group[..8], st.members.len(), if pending { ", this device waiting to be signed in" } else { "" }));
        out.push(json!({"name": gs.name, "group": st.group, "members": st.members.len(), "pending": pending}));
    }
    if lines.is_empty() {
        lines.push("not in any group yet".into());
    }
    reply.send(json!({"msg": lines.join("\n"), "groups": out})).await
}

async fn group_status(d: &D, gs: &G, reply: &mut Reply) -> Result<()> {
    let (m, held) = {
        let g = gs.here.lock().unwrap();
        (g.membership.clone(), g.roots.iter().map(|r| r.public().id()).collect::<Vec<_>>())
    };
    let off = d.cfg.lock().unwrap().no_groups;
    let Some(m) = m else {
        let text = if off { "not in a group, and staying out of them (`hp2p group on`)" } else { "not in a group yet: the first device this one pairs with starts one (or `hp2p group create`)" };
        let named: Vec<String> = d.all_groups().iter().filter(|o| o.here.lock().unwrap().membership.is_some()).map(|o| o.name.clone()).collect();
        let text = if named.is_empty() { text.to_string() } else { format!("{text}\nnamed groups here: {} (`--group NAME`)", named.join(", ")) };
        return reply.send(json!({"msg": text, "in_group": false, "local_roots": []})).await;
    };
    let st = m.state()?;
    let online: HashMap<String, bool> = match tokio::time::timeout(Duration::from_secs(5), group::devices(&d.opts()?, &m)).await {
        Ok(Ok(l)) => l.into_iter().map(|x| (x.id, x.online)).collect(),
        _ => HashMap::new(),
    };
    let peers = d.peers.lock().unwrap().clone();
    let me = m.me().to_string();
    let flag = if gs.name == DEFAULT_GROUP { String::new() } else { format!(" --group {}", gs.name) };
    let mut lines = vec![format!(
        "{}group {} (this device: \"{}\", {})",
        if gs.name == DEFAULT_GROUP { String::new() } else { format!("{}: ", gs.name) },
        &st.group[..8],
        m.name,
        if st.members.contains_key(&me) { "a member".to_string() } else { format!("waiting for a root to sign it in: `hp2p group admit me{flag}` with a security key") }
    )];
    lines.push(format!("roots (list v{}):", st.roster.version));
    for r in &st.roster.roots {
        let id = r.key.id();
        lines.push(format!("  {id}  {:<24} {}{}", r.label, r.kind, if held.contains(&id) { ", held here" } else { "" }));
    }
    lines.push("members:".into());
    for c in st.members.values() {
        let paired = peers.values().find(|p| p.in_group() == gs.name && p.member.as_deref() == Some(&c.member)).map(|p| format!(", paired as {}", p.name)).unwrap_or_default();
        let on = match online.get(&group::device_id(&c.member)) {
            Some(true) => ", online",
            Some(false) => ", offline",
            None => "",
        };
        lines.push(format!(
            "  {:<24} {}{}{}{}",
            c.name,
            &c.member[..10],
            if c.browser { " browser" } else { "" },
            if c.member == me { ", this device" } else { on },
            paired
        ));
    }
    if !st.revoked.is_empty() {
        lines.push(format!("revoked: {}", st.revoked.len()));
    }
    let others: Vec<String> = d.all_groups().iter().filter(|o| o.name != gs.name && o.here.lock().unwrap().membership.is_some()).map(|o| o.name.clone()).collect();
    if !others.is_empty() {
        lines.push(format!("other groups here: {} (`--group NAME`)", others.join(", ")));
    }
    let local_roots: Vec<String> = st.roster.roots.iter().map(|r| r.key.id()).filter(|id| held.contains(id)).collect();
    reply
        .send(json!({"msg": lines.join("\n"), "in_group": true, "group": st.group, "local_roots": local_roots,
            "roots": st.roster.roots.iter().map(|r| json!({"id": r.key.id(), "label": r.label, "kind": r.kind})).collect::<Vec<_>>()}))
        .await
}

async fn group_client(args: &[String], pos: &[String]) -> Result<()> {
    let sub = pos.first().map(String::as_str).unwrap_or("status");
    // Whether this device holds a root that may sign (not one of `except`).
    let group = opt(args, "--group");
    let can_sign = async |except: &[String]| -> Result<(bool, Value)> {
        let out = request(json!({"cmd": "group", "sub": "status_quiet", "group": group}), true).await.ok();
        let st = match out {
            Some(o) => o.into_iter().next().unwrap_or_default(),
            None => Value::Null,
        };
        let roots: Vec<String> = st["local_roots"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|v| v.as_str().map(String::from)).collect();
        Ok((roots.iter().any(|r| !except.iter().any(|e| r.starts_with(e.as_str()))), st))
    };
    let mut req = json!({"cmd": "group", "sub": sub, "group": group});
    match sub {
        "" | "status" => {
            req["sub"] = json!("status");
        }
        "list" | "create" | "leave" | "off" | "on" => {}
        "add-key" => {
            req["sub"] = json!("add_root");
            let rp = key_rp(args).await?;
            let (ok, _) = can_sign(&[]).await?;
            eprintln!("The security key to add as a root:");
            req["prf"] = json!(touch_key(&rp)?);
            req["label"] = json!(opt(args, "--label").unwrap_or_else(|| "security key".into()));
            if !ok {
                eprintln!("No root here to sign with. Now a security key that is a root already:");
                req["signer_prf"] = json!(touch_key(&rp)?);
            }
        }
        "retire" | "revoke" | "admit" => {
            let Some(arg) = pos.get(1) else { bail!("usage: hp2p group {sub} {}", if sub == "retire" { "ROOT|file" } else { "NAME" }) };
            if sub == "retire" {
                req["root"] = json!(arg);
            } else {
                req["who"] = json!(arg);
            }
            let (ok, st) = can_sign(&[]).await?;
            let mut ok = ok;
            if sub == "retire" {
                // The root that signs can't be one being retired.
                let retiring: Vec<String> = st["roots"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| if arg == "file" { r["kind"] == "file" } else { r["id"].as_str().is_some_and(|i| i.starts_with(arg.as_str())) })
                    .filter_map(|r| r["id"].as_str().map(String::from))
                    .collect();
                ok = can_sign(&retiring).await?.0;
            }
            if !ok || flag(args, "--touch") {
                let rp = key_rp(args).await?;
                eprintln!("Signing with a security key that is a root of the group:");
                req["signer_prf"] = json!(touch_key(&rp)?);
            }
        }
        s => bail!("usage: hp2p group [list|create|add-key|retire|revoke|admit|leave|off|on] [--group NAME], not {s}"),
    }
    request(req, true).await?;
    Ok(())
}

// ---------- invites ----------

fn invites_path() -> PathBuf {
    home().join("invites.json")
}

fn load_invites() -> HashMap<u32, Invite> {
    let all: Vec<Invite> = std::fs::read(invites_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    all.into_iter().filter(|i| i.live()).map(|i| (i.id, i)).collect()
}

fn save_invites(d: &D) -> Result<()> {
    let mut all: Vec<Invite> = d.invites.lock().unwrap().values().cloned().collect();
    all.sort_by_key(|i| i.created_at);
    write_private(&invites_path(), &serde_json::to_vec_pretty(&all)?)
}

/// Withdraw an invite here and on the Worker.
async fn drop_invite(d: &D, id: u32, why: &str) {
    let inv = d.invites.lock().unwrap().remove(&id);
    let _ = save_invites(d);
    if let Some(inv) = inv {
        if let Ok(o) = d.opts() {
            let _ = hp2p::invite::revoke(&o, &inv).await;
        }
        d.emit(json!({"event": "invite_closed", "id": id, "why": why}));
    }
}

/// Answer the knocks on one invite until it's used up, expires or is withdrawn.
async fn serve_invite(d: D, id: u32) {
    let Some(inv) = d.invites.lock().unwrap().get(&id).cloned() else { return };
    let Ok(opts) = d.opts() else { return };
    let mut lobby = hp2p::Lobby::new(&opts, &inv);
    loop {
        let knock = match lobby.next().await {
            Ok(k) => k,
            Err(e) => {
                if d.invites.lock().unwrap().remove(&id).is_some() {
                    let _ = save_invites(&d);
                    d.emit(json!({"event": "invite_closed", "id": id, "why": format!("{e:#}")}));
                }
                return;
            }
        };
        // Take a use now, so knocks at once can't pair more devices than it allows, and
        // count the run as a possible wrong guess until it ends.
        let inv = {
            let mut all = d.invites.lock().unwrap();
            let Some(i) = all.get_mut(&id) else { return };
            if !i.may_answer() {
                continue;
            }
            if let Some(u) = i.uses_left.as_mut() {
                *u -= 1;
            }
            i.inflight += 1;
            i.clone()
        };
        let (d, opts) = (d.clone(), opts.clone());
        tokio::spawn(async move {
            let r = Box::pin(hp2p::invite::answer(&opts, &inv, &knock)).await;
            let (closing, why) = {
                let mut all = d.invites.lock().unwrap();
                let Some(i) = all.get_mut(&id) else { return };
                i.inflight -= 1;
                i.record(&r);
                if r.is_err() {
                    if let Some(u) = i.uses_left.as_mut() {
                        *u += 1;
                    }
                }
                let why = if i.uses_left == Some(0) { "used up" } else { "" };
                (!why.is_empty(), why)
            };
            let _ = save_invites(&d);
            match r {
                Ok(s) => {
                    let (route, _) = s.current_route();
                    match add_paired_in(&d, s, inv.name.as_deref(), inv.group.as_deref()) {
                        Ok(name) => d.emit(json!({"event": "paired", "peer": name, "invite": id, "route": route})),
                        Err(e) => d.emit(json!({"event": "invite_error", "invite": id, "error": format!("{e:#}")})),
                    }
                }
                Err(e) => {
                    d.report("invite.answer", "pairing", &e);
                    d.emit(json!({"event": "invite_failed", "invite": id, "error": format!("{e:#}")}));
                }
            }
            if closing {
                drop_invite(&d, id, why).await;
            }
        });
    }
}

/// "30m", "24h", "7d", or seconds.
fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().with_context(|| format!("usage: a time like 30m, 24h or 7d, not {s}"))?;
    let secs = match unit {
        "" | "s" => n,
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86400,
        "w" => n * 7 * 86400,
        _ => bail!("usage: a time like 30m, 24h or 7d, not {s}"),
    };
    Ok(Duration::from_secs(secs))
}

fn describe_invite(inv: &Invite) -> String {
    let left = (inv.expires_at.saturating_sub(now_secs())) / 60;
    let left = if left >= 2 * 24 * 60 { format!("{} days", left / (24 * 60)) } else if left >= 120 { format!("{} hours", left / 60) } else { format!("{left} min") };
    let uses = match inv.uses_left {
        None => "any number of devices".to_string(),
        Some(1) => "1 more device".to_string(),
        Some(n) => format!("{n} more devices"),
    };
    let wrong = if inv.failures > 0 { format!(", {} wrong codes", inv.failures) } else { String::new() };
    format!("invite {}: {uses}, for {left}; used {} times{wrong}", inv.id, inv.used)
}

async fn invite_cmd(d: D, req: &Value, reply: &mut Reply) -> Result<()> {
    let opts = d.opts()?;
    let mut spec = InviteSpec::default();
    if let Some(u) = str_arg(req, "uses") {
        spec.uses = if u == "unlimited" || u == "any" { 0 } else { u.parse().context("usage: --uses N (0 for no limit)")? };
    }
    if let Some(e) = str_arg(req, "expires") {
        spec.ttl = parse_duration(e)?;
        if spec.ttl > hp2p::invite::MAX_TTL {
            bail!("usage: an invite lasts 30 days at most");
        }
    }
    if let Some(w) = str_arg(req, "words") {
        spec.words = w.parse().context("usage: --words N")?;
        if spec.words < 4 {
            bail!("usage: an invite has at least 4 words (--words 4 to 8)");
        }
    }
    let mut inv = hp2p::invite::create(&opts, &spec).await?;
    inv.name = str_arg(req, "name").map(String::from);
    inv.group = group_arg(req)?.filter(|g| g != DEFAULT_GROUP);
    inv.grants = grants_arg(req);
    let id = inv.id;
    d.invites.lock().unwrap().insert(id, inv.clone());
    save_invites(&d)?;
    tokio::spawn(serve_invite(d.clone(), id));
    let base = opts.base();
    let msg = pair_instructions(&qr_text(&inv.link()), &base, &inv.code(), &inv.link(), &format!("{}.", describe_invite(&inv)));
    reply
        .send(json!({"msg": format!("{msg}\n\nhp2p pairs each device that uses it while hp2p runs here. `hp2p invites` lists invites; `hp2p revoke {id}` withdraws this one."),
            "id": id, "code": inv.code(), "link": inv.link(), "expires_at": inv.expires_at}))
        .await
}

/// Every way another device can join with `code`: the QR code and link for a phone or any
/// browser, the code to type on the web page, and the commands for a Linux machine.
fn pair_instructions(qr: &str, base: &str, code: &str, link: &str, lasts: &str) -> String {
    let site = base.trim_start_matches("https://").trim_start_matches("http://");
    let mut m = format!("{qr}\nPair another device with code {code}\n{lasts}\n\n");
    m += &format!("  Phone or browser:  scan the QR code, or open {link}\n");
    m += &format!("                     (or open {site} and type {code})\n");
    if let Some(url) = INSTALL_URL {
        m += &format!("  New Linux machine: curl -fsSL {url} | sh -s -- pair {code}\n");
    }
    m += &format!("  Has hp2p already:  hp2p pair {code}");
    m
}

// ---------- the client side ----------

/// An error the daemon sent back; the daemon has reported it already.
#[derive(Debug)]
struct FromDaemon(String);

impl std::fmt::Display for FromDaemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FromDaemon {}

/// Save a panic and the recent log, so the daemon reports it when it next starts.
fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = format!("{info}");
        let body = json!({"message": msg.chars().take(400).collect::<String>(), "log": errors::tail()});
        let _ = write_private(&home().join("last-crash.json"), body.to_string().as_bytes());
        prev(info);
    }));
}

fn start_daemon(worker: Option<&str>, no_reports: Option<bool>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let dir = home();
    make_private_dir(&dir)?;
    let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("daemon.log"))?;
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg("up").arg("--foreground");
    if let Some(w) = worker {
        cmd.arg("--worker").arg(w);
    }
    match no_reports {
        Some(true) => {
            cmd.arg("--no-reports");
        }
        Some(false) => {
            cmd.arg("--reports");
        }
        None => {}
    }
    cmd.stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log).process_group(0);
    cmd.spawn().context("starting the daemon")?;
    Ok(())
}

/// This build: its commit in released binaries, else the crate version. A daemon that
/// answers `ping` with another build (or none, from before builds were reported) is
/// restarted on this one, since an old daemon may call Worker routes that are gone.
const BUILD: &str = match option_env!("HP2P_COMMIT") {
    Some(c) => c,
    None => env!("CARGO_PKG_VERSION"),
};

/// The build the running daemon reports, "" for one too old to say, None if none answers.
async fn running_build() -> Option<String> {
    let ask = async {
        let s = UnixStream::connect(socket_path()).await.ok()?;
        let (r, mut w) = s.into_split();
        w.write_all(b"{\"cmd\":\"ping\"}\n").await.ok()?;
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let v: Value = serde_json::from_str(&l).ok()?;
            if v.get("pong").is_some() {
                return Some(v["build"].as_str().unwrap_or("").to_string());
            }
        }
        None
    };
    tokio::time::timeout(Duration::from_secs(3), ask).await.ok().flatten()
}

fn service_unit() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"))
        .join("systemd/user/hp2p.service")
}

/// Released builds only: if the running daemon is another build, restart it on this one
/// (through systemd when hp2p runs as the user service, else by stopping and starting it).
async fn restart_if_stale() -> Result<()> {
    if option_env!("HP2P_COMMIT").is_none() {
        return Ok(());
    }
    let Some(running) = running_build().await else { return Ok(()) };
    if running == BUILD {
        return Ok(());
    }
    let was = if running.is_empty() { "An older hp2p".to_string() } else { format!("hp2p {running}") };
    eprintln!("{was} was running; restarting it on this version ({BUILD}).");
    let systemd = service_unit().exists()
        && std::process::Command::new("systemctl")
            .args(["--user", "restart", "hp2p.service"])
            .status()
            .is_ok_and(|s| s.success());
    if !systemd {
        let _ = request_raw(json!({"cmd": "down"})).await;
        for _ in 0..50 {
            if UnixStream::connect(socket_path()).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        start_daemon(None, None)?;
    }
    for _ in 0..50 {
        if running_build().await.as_deref() == Some(BUILD) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("hp2p didn't restart on this version; run `hp2p down`, then try again (log: {})", home().join("daemon.log").display())
}

/// Send one request and wait for it to finish, printing nothing.
async fn request_raw(req: Value) -> Result<()> {
    let s = UnixStream::connect(socket_path()).await?;
    let (r, mut w) = s.into_split();
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut lines = BufReader::new(r).lines();
    while let Some(l) = lines.next_line().await? {
        if serde_json::from_str::<Value>(&l)?.get("done").is_some() {
            break;
        }
    }
    Ok(())
}

async fn connect(autostart: bool) -> Result<UnixStream> {
    if autostart {
        restart_if_stale().await?;
    }
    if let Ok(s) = UnixStream::connect(socket_path()).await {
        return Ok(s);
    }
    if !autostart {
        bail!("hp2p isn't running; start it with `hp2p`");
    }
    start_daemon(None, None)?;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(s) = UnixStream::connect(socket_path()).await {
            return Ok(s);
        }
    }
    bail!("hp2p didn't start; its log is {}", home().join("daemon.log").display())
}

/// Send one request and print what comes back. Returns the replies that carried data.
async fn request(req: Value, autostart: bool) -> Result<Vec<Value>> {
    let s = connect(autostart).await?;
    let (r, mut w) = s.into_split();
    let mut line = serde_json::to_vec(&req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut lines = BufReader::new(r).lines();
    let mut out = vec![];
    // Keep the write half open: a long-running command stops when this process goes away.
    while let Some(l) = lines.next_line().await? {
        let v: Value = serde_json::from_str(&l)?;
        if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
            return Err(anyhow::Error::new(FromDaemon(e.to_string())));
        }
        if v.get("done").is_some() {
            return Ok(out);
        }
        if let Some(m) = v.get("msg").and_then(|m| m.as_str()) {
            println!("{m}");
        }
        out.push(v);
    }
    bail!("the daemon closed the connection")
}

fn print_status(v: &Value) {
    let s = &v["status"];
    println!("worker  {}", s["worker"].as_str().filter(|w| !w.is_empty()).unwrap_or("(not set)"));
    println!("inbox   {}", s["inbox"].as_str().unwrap_or("?"));
    let fwd: Vec<String> = s["forwarded"].as_array().into_iter().flatten().map(|p| p.to_string()).collect();
    println!("ports   {}", if fwd.is_empty() { "none forwarded".into() } else { fwd.join(", ") });
    let peers = s["peers"].as_array().cloned().unwrap_or_default();
    if peers.is_empty() {
        println!("\nNo peers yet. Pair one with `hp2p pair`.");
        return;
    }
    for p in peers {
        let host = p["hostname"].as_str().map(|h| format!(" ({h})")).unwrap_or_default();
        let kind = if p["browser"].as_bool() == Some(true) { " [browser]" } else { "" };
        let rtt = p["rtt_ms"].as_f64().map(|r| format!(", {r:.1} ms")).unwrap_or_default();
        println!(
            "\n{}{host}{kind}: {} for {}s, route {}{rtt}",
            p["name"].as_str().unwrap_or("?"),
            p["state"].as_str().unwrap_or("?"),
            p["for_secs"],
            p["route"].as_str().unwrap_or("none")
        );
        if let Some(g) = p["grants"].as_array() {
            let g: Vec<&str> = g.iter().filter_map(|x| x.as_str()).collect();
            println!("  may use only: {}", if g.is_empty() { "nothing".to_string() } else { g.join(", ") });
        }
        if let Some(r) = p["report"].as_object() {
            let started = r.get("started_on").and_then(|v| v.as_str()).unwrap_or("?");
            let sel = r.get("selected").and_then(|v| v.as_str()).unwrap_or("?");
            let up = r.get("upgrade_ms").and_then(|v| v.as_f64()).map(|m| format!(" after {m:.0} ms")).unwrap_or_default();
            println!("  started on {started}, moved to {sel}{up}");
            if let Some(kx) = r.get("key_exchange").and_then(|v| v.as_str()) {
                let pq = if kx.contains("MLKEM") { " (post-quantum hybrid)" } else { " (classical)" };
                println!("  key exchange {kx}{pq}");
            }
            for route in r.get("routes").and_then(|v| v.as_array()).into_iter().flatten() {
                let why = route["reason"].as_str().map(|w| format!(" ({w})")).unwrap_or_default();
                let rtt = route["rtt_ms"].as_f64().map(|r| format!(" {r:.1} ms")).unwrap_or_default();
                println!("  {:<16} {}{rtt}{why}", route["route"].as_str().unwrap_or("?"), route["state"].as_str().unwrap_or("?"));
            }
            // This machine's public address candidates for hole punching.
            let pb = &p["public"];
            if pb.is_object() {
                let port = pb["local_port"].as_u64().map(|p| p.to_string()).unwrap_or_else(|| "?".into());
                let stun = pb["stun"].as_str().map(String::from).unwrap_or_else(|| {
                    format!("none ({})", pb["stun_error"].as_str().unwrap_or("no answer"))
                });
                let seen = pb["worker_seen"].as_str().map(|a| format!("{a} ({})", pb["worker_note"].as_str().unwrap_or("")))
                    .unwrap_or_else(|| format!("none ({})", pb["worker_note"].as_str().unwrap_or("?")));
                println!("  public address: STUN {stun}; Worker saw {seen}; local UDP port {port}");
            }
        } else if let Some(e) = p["last_error"].as_str() {
            println!("  last error: {e}");
        }
    }
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

/// Positional arguments after the command, skipping options and their values.
fn positional(args: &[String]) -> Vec<String> {
    let with_value = ["--worker", "--name", "--dir", "--listen", "--uses", "--expires", "--words", "--allow", "--rp", "--group"];
    let mut out = vec![];
    let mut i = 2;
    while i < args.len() {
        if with_value.contains(&args[i].as_str()) {
            i += 2;
        } else if args[i].starts_with("--") {
            i += 1;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    out
}

fn service(action: &str) -> Result<()> {
    let unit_dir = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"))
        .join("systemd/user");
    let unit = unit_dir.join("hp2p.service");
    let systemctl = |args: &[&str]| -> bool {
        std::process::Command::new("systemctl").arg("--user").args(args).status().map(|s| s.success()).unwrap_or(false)
    };
    match action {
        "install" => {
            let exe = std::env::current_exe()?;
            let mut env = String::new();
            for k in ["HP2P_HOME", "HP2P_WORKER"] {
                if let Ok(v) = std::env::var(k) {
                    if !v.is_empty() {
                        env.push_str(&format!("Environment={k}={v}\n"));
                    }
                }
            }
            let text = format!(
                "[Unit]\nDescription=hp2p peer-to-peer daemon\n\n\
                 [Service]\nExecStart={} up --foreground\n{env}Restart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n",
                exe.display()
            );
            std::fs::create_dir_all(&unit_dir)?;
            std::fs::write(&unit, text)?;
            println!("wrote {}", unit.display());
            // A daemon started by hand would hold the socket.
            if std::os::unix::net::UnixStream::connect(socket_path()).is_ok() {
                let rt = tokio::runtime::Runtime::new()?;
                let _ = rt.block_on(request(json!({"cmd": "down"}), false));
                std::thread::sleep(Duration::from_millis(500));
            }
            if systemctl(&["daemon-reload"]) && systemctl(&["enable", "--now", "hp2p.service"]) {
                println!("hp2p now starts at login. To keep it running while you're logged out: loginctl enable-linger $USER");
            } else {
                println!("couldn't reach systemd; run: systemctl --user daemon-reload && systemctl --user enable --now hp2p.service");
            }
        }
        "uninstall" => {
            systemctl(&["disable", "--now", "hp2p.service"]);
            let _ = std::fs::remove_file(&unit);
            systemctl(&["daemon-reload"]);
            println!("removed {}", unit.display());
        }
        _ => bail!("usage: hp2p service install|uninstall"),
    }
    Ok(())
}

async fn run(args: Vec<String>) -> Result<()> {
    let cmd = args.get(1).map(String::as_str).unwrap_or("start");
    let pos = positional(&args);
    match cmd {
        "-h" | "--help" | "help" => println!("{USAGE}"),
        "-V" | "--version" => match option_env!("HP2P_COMMIT") {
            Some(c) => println!("hp2p {} ({c})", env!("CARGO_PKG_VERSION")),
            None => println!("hp2p {}", env!("CARGO_PKG_VERSION")),
        },
        "up" => {
            let worker = opt(&args, "--worker");
            let no_reports = if flag(&args, "--no-reports") {
                Some(true)
            } else if flag(&args, "--reports") {
                Some(false)
            } else {
                None
            };
            if flag(&args, "--foreground") {
                tracing_subscriber::fmt()
                    .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
                    .with_writer(std::io::stderr)
                    .init();
                install_panic_hook();
                let res = daemon(worker.clone(), no_reports).await;
                if let Err(e) = &res {
                    if UnixStream::connect(socket_path()).await.is_err() && no_reports != Some(true) && !Config::load().no_reports {
                        let w = worker
                            .or_else(|| std::env::var("HP2P_WORKER").ok())
                            .or_else(|| Some(Config::load().worker).filter(|w| !w.is_empty()))
                            .unwrap_or_else(|| DEFAULT_WORKER.to_string());
                        errors::report(&w, ErrorReport::new("daemon.start", "daemon", "local", e)).await;
                    }
                }
                return res;
            }
            restart_if_stale().await?;
            if UnixStream::connect(socket_path()).await.is_ok() {
                if let Some(w) = worker {
                    bail!("hp2p is already running; stop it with `hp2p down`, then run `hp2p up --worker {w}`");
                }
                if no_reports.is_some() {
                    bail!("hp2p is already running; stop it with `hp2p down`, then run `hp2p up` with that flag");
                }
                println!("hp2p is already running");
                return Ok(());
            }
            start_daemon(worker.as_deref(), no_reports)?;
            request(json!({"cmd": "ping"}), false).await.or_else(|_| {
                std::thread::sleep(Duration::from_millis(500));
                Ok::<_, anyhow::Error>(vec![])
            })?;
            println!("hp2p started (state in {})", home().display());
            println!("Next: `hp2p pair` shows a QR code, a link and a code for another device.");
        }
        "start" => {
            // Start with the saved settings, then show where things stand.
            let fresh = UnixStream::connect(socket_path()).await.is_err();
            let out = request(json!({"cmd": "status"}), true).await?;
            if fresh {
                println!("hp2p started (state in {})\n", home().display());
            }
            if let Some(v) = out.first() {
                print_status(v);
            }
        }
        "down" => {
            request(json!({"cmd": "down"}), false).await?;
        }
        // For install.sh: restart a running daemon that is another build; start nothing.
        "ping" => restart_if_stale().await?,
        "doctor" => doctor().await?,
        "pair" => {
            request(json!({"cmd": "pair", "code": pos.first(), "name": opt(&args, "--name"), "allow": opt(&args, "--allow"), "group": opt(&args, "--group")}), true).await?;
        }
        "invite" => {
            if pos.first().map(String::as_str) == Some("revoke") {
                let [_, id] = pos.as_slice() else { bail!("usage: hp2p revoke ID") };
                request(json!({"cmd": "revoke", "id": id}), true).await?;
                return Ok(());
            }
            request(
                json!({"cmd": "invite", "uses": opt(&args, "--uses"), "expires": opt(&args, "--expires"),
                    "words": opt(&args, "--words"), "name": opt(&args, "--name"), "allow": opt(&args, "--allow"),
                    "group": opt(&args, "--group")}),
                true,
            )
            .await?;
        }
        "invites" => {
            request(json!({"cmd": "invites"}), true).await?;
        }
        "revoke" => {
            let [id] = pos.as_slice() else { bail!("usage: hp2p revoke ID (`hp2p invites` lists them)") };
            request(json!({"cmd": "revoke", "id": id}), true).await?;
        }
        "allow" => {
            let [peer, what] = pos.as_slice() else { bail!("usage: hp2p allow NAME all|PROTO,...") };
            request(json!({"cmd": "allow", "peer": peer, "allow": what}), true).await?;
        }
        "status" => {
            let out = request(json!({"cmd": "status"}), true).await?;
            if flag(&args, "--json") {
                println!("{}", serde_json::to_string_pretty(&out.first().cloned().unwrap_or_default())?);
            } else if let Some(v) = out.first() {
                print_status(v);
            }
        }
        "send" => {
            let [peer, file] = pos.as_slice() else { bail!("usage: hp2p send PEER FILE") };
            let path = std::fs::canonicalize(file).with_context(|| format!("can't find {file}"))?;
            request(json!({"cmd": "send", "peer": peer, "path": path}), true).await?;
        }
        "recv" => {
            let dir = opt(&args, "--dir").map(|d| std::path::absolute(d)).transpose()?;
            request(json!({"cmd": "recv", "dir": dir, "once": flag(&args, "--once")}), true).await?;
        }
        "chat" => {
            let Some((peer, words)) = pos.split_first() else { bail!("usage: hp2p chat PEER TEXT") };
            request(json!({"cmd": "chat", "peer": peer, "text": words.join(" ")}), true).await?;
        }
        "forward" => {
            let [port] = pos.as_slice() else { bail!("usage: hp2p forward PORT [--remove]") };
            request(json!({"cmd": "forward", "port": port.parse::<u16>()?, "remove": flag(&args, "--remove")}), true).await?;
        }
        "open" => {
            let [peer, port] = pos.as_slice() else { bail!("usage: hp2p open PEER PORT [--listen ADDR]") };
            request(json!({"cmd": "open", "peer": peer, "port": port.parse::<u16>()?, "listen": opt(&args, "--listen")}), true).await?;
        }
        "key" => key_client(&args, &pos).await?,
        "group" => group_client(&args, &pos).await?,
        "unpair" | "forget" => {
            let [peer] = pos.as_slice() else { bail!("usage: hp2p unpair NAME (see `hp2p status` for names)") };
            request(json!({"cmd": "forget", "peer": peer}), true).await?;
        }
        "service" => service(pos.first().map(String::as_str).unwrap_or(""))?,
        "install-service" => service("install")?,
        "uninstall-service" => service("uninstall")?,
        c => bail!("unknown command {c}; `hp2p help` lists them"),
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let service_action = match args.get(1).map(String::as_str) {
        Some("service") => Some(args.get(2).map(String::as_str).unwrap_or("")),
        Some("install-service") => Some("install"),
        Some("uninstall-service") => Some("uninstall"),
        _ => None,
    };
    if let Some(action) = service_action {
        if let Err(e) = service(action) {
            eprintln!("hp2p: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let cmd: String = args.get(1).cloned().unwrap_or_default().chars().take(16).collect();
    let code = match rt.block_on(run(args)) {
        Ok(()) => 0,
        Err(e) => {
            let msg = format!("{e:#}");
            let user_slip = is_user_slip(&msg);
            eprintln!("hp2p: {}", plain(&msg));
            if !user_slip && cmd != "doctor" {
                eprintln!("`hp2p doctor` checks this device's connection and says what to fix.");
            }
            // Errors the daemon sent back are reported by the daemon. Report the rest
            // (the daemon not starting, a socket problem) from here.
            if e.downcast_ref::<FromDaemon>().is_none() && cmd != "up" && !user_slip {
                let worker = std::env::var("HP2P_WORKER")
                    .ok()
                    .filter(|w| !w.is_empty())
                    .or_else(|| Some(Config::load().worker).filter(|w| !w.is_empty()))
                    .unwrap_or_else(|| DEFAULT_WORKER.to_string());
                let r = ErrorReport::new(&format!("cli.{cmd}"), "cli", "local", &e);
                let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), errors::report(&worker, r)).await });
            }
            1
        }
    };
    std::process::exit(code);
}

/// Mistakes in what was typed (a wrong peer name, a missing file) aren't reported.
fn is_user_slip(msg: &str) -> bool {
    ["usage:", "unknown command", "can't find", "no peer called", "which peer", "hp2p is already running", "no invite"].iter().any(|p| msg.starts_with(p))
}

/// Long error chains, said plainly: what went wrong first, then the detail.
fn plain(msg: &str) -> String {
    let hints: [(&str, &str); 5] = [
        ("Connection refused", "hp2p isn't running; start it with `hp2p`"),
        ("couldn't reach the Worker", "can't reach the HP2P Worker; check this device's internet connection or proxy"),
        ("dns error", "can't look up the HP2P Worker's name; check this device's internet connection"),
        ("didn't answer within", "the other device didn't answer; it may be off, asleep or offline, and hp2p keeps trying"),
        ("timed out", "the connection timed out; hp2p keeps trying"),
    ];
    match hints.iter().find(|(k, _)| msg.contains(k)) {
        Some((_, h)) if !msg.starts_with(h) => format!("{h}\n  (detail: {msg})"),
        _ => msg.to_string(),
    }
}

/// `hp2p doctor`: check each thing a connection needs, and say what to fix.
async fn doctor() -> Result<()> {
    let mut problems = 0;
    let mut line = |ok: bool, text: String| {
        if !ok {
            problems += 1;
        }
        println!("{} {text}", if ok { "ok  " } else { "FIX " });
    };
    match option_env!("HP2P_COMMIT") {
        Some(c) => println!("hp2p {} ({c})\n", env!("CARGO_PKG_VERSION")),
        None => println!("hp2p {}\n", env!("CARGO_PKG_VERSION")),
    }

    // hp2p itself.
    let cfg = Config::load();
    let running = UnixStream::connect(socket_path()).await.is_ok();
    line(running, if running { "hp2p is running".into() } else { "hp2p isn't running: start it with `hp2p`".into() });
    let unit = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"))
        .join("systemd/user/hp2p.service");
    if unit.exists() {
        println!("ok   starts at login (systemd user service)");
    } else {
        println!("--   doesn't start at login; `hp2p install-service` sets that up");
    }

    // The Worker, over HTTPS (and any proxy).
    let worker = std::env::var("HP2P_WORKER")
        .ok()
        .filter(|w| !w.is_empty())
        .or_else(|| Some(cfg.worker.clone()).filter(|w| !w.is_empty()))
        .unwrap_or_else(|| DEFAULT_WORKER.to_string());
    if let Ok(p) = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")) {
        if !p.is_empty() {
            println!("--   using the proxy in HTTPS_PROXY");
        }
    }
    let host = url::Url::parse(&worker).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or(worker.clone());
    let t = Instant::now();
    let res = async {
        let c = reqwest::Client::builder().timeout(Duration::from_secs(10)).user_agent(hp2p::USER_AGENT).build()?;
        let r = c.get(format!("{}/whoami", worker.trim_end_matches('/'))).send().await?;
        let challenged = r.headers().get("cf-mitigated").is_some_and(|v| v == "challenge");
        anyhow::Ok((r.status(), challenged))
    }
    .await;
    match res {
        Ok((st, _)) if st.is_success() => line(true, format!("reaches the Worker at {host} ({} ms)", t.elapsed().as_millis())),
        Ok((st, true)) => line(false, format!("Cloudflare challenged the request to {host} ({st}) before it reached the Worker: a bot or WAF setting on its zone blocks the CLI")),
        Ok((st, false)) => line(false, format!("the Worker at {host} answered {st}: it may be down or out of date")),
        Err(e) => line(false, format!("can't reach the Worker at {host}: check the internet connection or proxy\n     ({e:#})")),
    }

    // UDP, for direct paths between installed apps.
    let probe = hp2p::stun::probe().await;
    match (&probe.mapped, &probe.error) {
        (Some(_), _) => println!("ok   UDP works: direct connections to other installed apps are possible"),
        (None, e) => println!(
            "--   UDP to Cloudflare's STUN server got no answer ({}): sessions still work, over the relay or TURN",
            e.as_deref().unwrap_or("blocked")
        ),
    }
    let net = probe.net_info();
    let ports = net.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" and ");
    match net.nat.as_str() {
        "open" => println!("ok   no NAT: this device's own address is public"),
        "endpoint-independent" => {
            println!("ok   NAT keeps one public port for every destination ({ports}): hole punching usually works")
        }
        "symmetric" => println!(
            "--   NAT gives each destination its own public port ({ports}, symmetric): direct paths need the other device on an open or forwarded port, else TURN carries it"
        ),
        _ => {}
    }
    for n in &net.notes {
        println!("--   {n}");
    }

    // Reports.
    if cfg.no_reports || !errors::enabled() {
        println!("--   error and connection reports are off");
    } else {
        println!("--   error and connection reports go to the Worker (no addresses or content); `hp2p up --no-reports` turns them off");
    }

    // Paired devices.
    if running {
        if let Ok(out) = request(json!({"cmd": "status"}), false).await {
            let peers = out.first().and_then(|v| v["status"]["peers"].as_array().cloned()).unwrap_or_default();
            if peers.is_empty() {
                println!("--   no paired devices yet; `hp2p pair` adds one");
            }
            for p in peers {
                let name = p["name"].as_str().unwrap_or("?");
                let state = p["state"].as_str().unwrap_or("?");
                match state {
                    "connected" => line(true, format!("{name}: connected, route {}", p["route"].as_str().unwrap_or("none"))),
                    "waiting for the peer" => println!("--   {name}: waiting for it to connect (it may be off or asleep)"),
                    _ => {
                        let why = p["last_error"].as_str().map(|e| format!(": {}", plain(e))).unwrap_or_default();
                        line(false, format!("{name}: {state}{why}"));
                    }
                }
            }
        }
    }

    println!();
    if problems == 0 {
        println!("Nothing to fix.");
    } else {
        println!("{problems} thing{} to fix (marked FIX).", if problems == 1 { "" } else { "s" });
    }
    Ok(())
}

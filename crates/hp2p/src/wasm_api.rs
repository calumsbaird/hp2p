//! JavaScript API for the browser (and Node, for tests). Everything is in Rust; the page
//! only calls these functions and stores the pairing it gets back.
//!
//! ```js
//! import init, { host, join, reconnect } from "./pkg/hp2p.js";
//! await init();
//! const s = await join(location.origin, "42-maple-otter", (e) => log(e));
//! s.serve((msg) => log("peer: " + msg), (f) => log(f.name + " " + f.received)); // pings, chat, files
//! await s.ping();                       // ms, over one long-lived stream
//! await s.chat("hello");
//! await s.send_file("a.txt", bytes, (sent) => {}); // ms until the peer confirmed it
//! s.route();                            // "relay-websocket" | "webrtc" | ...
//! localStorage.pair = s.pair_record();  // reconnect later: reconnect("", localStorage.pair, ...)
//! ```
use std::{cell::RefCell, rc::Rc};

use js_sys::Function;
use wasm_bindgen::prelude::*;

use crate::{
    Options, PairRecord, Session,
    demo::{self, ChatOut, Incoming, Pinger},
};

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

fn err(e: anyhow::Error) -> JsError {
    JsError::new(&format!("{e:#}"))
}

/// Report a failure to the Worker in the background, then hand it to JavaScript.
fn reported(worker: &str, code: &str, fallback_stage: &'static str, e: anyhow::Error) -> JsError {
    let stage = crate::errors::stage_of(&e, fallback_stage);
    crate::errors::spawn_report(worker, crate::errors::ErrorReport::new(code, "browser", stage, &e));
    err(e)
}

/// Turn automatic error reports to the Worker on or off (they're on by default).
#[wasm_bindgen]
pub fn set_error_reports(on: bool) {
    crate::errors::set_enabled(on);
}

/// Report an error from the page itself (for example an uncaught exception). The recent
/// log (the library's events and anything passed to `log_line`) goes with it.
#[wasm_bindgen]
pub fn report_error(worker: String, code: String, stage: String, message: String) {
    crate::errors::spawn_report(
        &worker,
        crate::errors::ErrorReport { code, component: "page".into(), stage, message },
    );
}

/// Add a line to the log that is sent with error reports.
#[wasm_bindgen]
pub fn log_line(line: String) {
    crate::errors::log(line);
}

#[wasm_bindgen]
pub struct Hp2pSession {
    s: Rc<Session>,
    pinger: Rc<tokio::sync::Mutex<Option<Pinger>>>,
    chat: Rc<tokio::sync::Mutex<Option<ChatOut>>>,
    serving: RefCell<bool>,
    /// Pause switches for files being sent, by the id the page gave each one.
    pauses: Rc<RefCell<std::collections::HashMap<String, tokio::sync::watch::Sender<bool>>>>,
}

fn wrap(s: Session, on_event: Function) -> Hp2pSession {
    let s = Rc::new(s);
    let ev = s.clone();
    wasm_bindgen_futures::spawn_local(async move {
        while let Some(e) = ev.next_event().await {
            let _ = on_event.call1(&JsValue::NULL, &e.into());
        }
    });
    Hp2pSession { s, pinger: Default::default(), chat: Default::default(), serving: RefCell::new(false), pauses: Default::default() }
}

fn opts(worker: String, webrtc: Option<bool>) -> Options {
    let mut o = Options::new(worker);
    o.webrtc = webrtc.unwrap_or(true);
    o
}

/// Join with the code the other side shows (`42-maple-otter`).
#[wasm_bindgen]
pub async fn join(worker: String, code: String, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
    let s = crate::join(opts(worker.clone(), webrtc), &code).await.map_err(|e| reported(&worker, "pair.join", "pairing", e))?;
    Ok(wrap(s, on_event))
}

/// Host: `on_code(code, fragment)` gets the code to show and the `#` fragment for a link
/// (it carries a long secret), then this resolves when the other side joins.
#[wasm_bindgen]
pub async fn host(worker: String, on_code: Function, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
    let h = crate::host(opts(worker.clone(), webrtc)).await.map_err(|e| reported(&worker, "pair.host", "pairing", e))?;
    let _ = on_code.call2(&JsValue::NULL, &h.code.clone().into(), &h.fragment().into());
    let s = h.wait().await.map_err(|e| reported(&worker, "pair.host", "pairing", e))?;
    Ok(wrap(s, on_event))
}

/// Reconnect to a device paired earlier, using the JSON from `pair_record()`. An empty
/// `worker` uses the one saved in the record.
#[wasm_bindgen]
pub async fn reconnect(worker: String, record_json: String, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
    let rec: PairRecord = serde_json::from_str(&record_json).map_err(|e| JsError::new(&e.to_string()))?;
    let base = if worker.is_empty() { rec.worker.clone() } else { worker.clone() };
    let s = crate::reconnect(opts(worker, webrtc), &rec).await.map_err(|e| reported(&base, "session.reconnect", "relay", e))?;
    Ok(wrap(s, on_event))
}

#[wasm_bindgen]
impl Hp2pSession {
    /// Answer the other side's pings, pass its chat messages to `on_chat`, and its files
    /// to `on_file`. `on_file` gets an object `{name, size, received, done, speed_test,
    /// ms, data, error}` as the file arrives; `data` (a Uint8Array) is set once it's done,
    /// except for speed tests, which are counted and dropped.
    pub fn serve(&self, on_chat: Function, on_file: Option<Function>) {
        if self.serving.replace(true) {
            return;
        }
        let s = self.s.clone();
        wasm_bindgen_futures::spawn_local(async move {
            while let Some((send, recv)) = s.accept().await {
                let on_chat = on_chat.clone();
                let on_file = on_file.clone();
                wasm_bindgen_futures::spawn_local(async move {
                    match demo::classify(send, recv).await {
                        Ok(Incoming::Ping(send, recv)) => demo::echo(send, recv).await,
                        Ok(Incoming::Chat(mut recv)) => {
                            while let Some(m) = demo::read_chat(&mut recv).await {
                                let _ = on_chat.call1(&JsValue::NULL, &m.into());
                            }
                        }
                        Ok(Incoming::File(send, recv)) => receive_file(send, recv, on_file).await,
                        Err(_) => {}
                    }
                });
            }
        });
    }

    /// Round trip to the other side in milliseconds, over one long-lived stream.
    pub async fn ping(&self) -> Result<f64, JsError> {
        let mut g = self.pinger.lock().await;
        if g.is_none() {
            *g = Some(Pinger::open(&self.s).await.map_err(err)?);
        }
        let d = g.as_mut().unwrap().ping().await.map_err(err)?;
        Ok(d.as_secs_f64() * 1000.0)
    }

    /// Send a chat message.
    pub async fn chat(&self, text: String) -> Result<(), JsError> {
        let mut g = self.chat.lock().await;
        if g.is_none() {
            *g = Some(ChatOut::open(&self.s).await.map_err(err)?);
        }
        g.as_mut().unwrap().send(&text).await.map_err(err)
    }

    /// Send a file. `on_progress` gets the bytes sent so far. Resolves with the
    /// milliseconds from opening the stream until the other side confirmed every byte.
    /// With an `id`, the transfer can be held and let go with `pause_transfer`.
    pub async fn send_file(&self, name: String, data: Vec<u8>, on_progress: Option<Function>, id: Option<String>) -> Result<f64, JsError> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        if let Some(id) = &id {
            self.pauses.borrow_mut().insert(id.clone(), tx);
        }
        let r = demo::send_file_pausable(
            &self.s,
            &name,
            &data,
            |n| {
                if let Some(f) = &on_progress {
                    let _ = f.call1(&JsValue::NULL, &(n as f64).into());
                }
            },
            rx,
        )
        .await;
        if let Some(id) = &id {
            self.pauses.borrow_mut().remove(id);
        }
        Ok(r.map_err(err)?.as_secs_f64() * 1000.0)
    }

    /// Hold (`paused` true) or let go (false) a file being sent with that `id`. False when
    /// there's no such transfer (it already finished).
    /// Once this session has ended: the newer connection the same device opened to it,
    /// as a new session on the same endpoint, if that is why it ended (the other side's
    /// page reloaded or its app restarted). Use it instead of `reconnect`, and don't call
    /// `close` on this one. Host side only; undefined otherwise.
    pub fn take_newer(&self, on_event: Function) -> Option<Hp2pSession> {
        self.s.take_newer().map(|s| wrap(s, on_event))
    }

    pub fn pause_transfer(&self, id: String, paused: bool) -> bool {
        match self.pauses.borrow().get(&id) {
            Some(tx) => tx.send(paused).is_ok(),
            None => false,
        }
    }

    /// Installed apps only: this device's public address candidates, as JSON. In a
    /// browser it's always null (WebRTC finds the address itself).
    pub fn public_addrs(&self) -> String {
        self.s.public_addrs().to_string()
    }

    /// The other device's direct addresses that iroh knows, as a JSON array of
    /// `ip:port` strings. Empty when the other device is a browser.
    pub async fn peer_addrs(&self) -> String {
        serde_json::to_string(&self.s.peer_addrs().await).unwrap_or_else(|_| "[]".into())
    }

    /// The route carrying the session now.
    pub fn route(&self) -> String {
        self.s.current_route().0
    }

    /// RTT of the route in use, in milliseconds.
    pub fn route_rtt_ms(&self) -> Option<f64> {
        self.s.current_route().1.map(|d| d.as_secs_f64() * 1000.0)
    }

    /// "host" or "join".
    pub fn role(&self) -> String {
        self.s.role.to_string()
    }

    /// The other device's endpoint id.
    pub fn peer(&self) -> String {
        self.s.peer.to_string()
    }

    /// The connection report as JSON.
    pub fn report_json(&self) -> String {
        serde_json::to_string(&self.s.report()).unwrap_or_default()
    }

    /// The pairing as JSON, to keep (for example in localStorage) and pass to
    /// `reconnect` later. It holds this device's secret key.
    pub fn pair_record(&self) -> String {
        serde_json::to_string(&self.s.pair_record()).unwrap_or_default()
    }

    pub async fn close(&self) {
        self.s.close().await;
    }

    /// The connection state: "relay", "upgrading", "direct", "turn", "relay-only" or
    /// "closed". The report's `history` says how it got there.
    pub fn state(&self) -> String {
        self.s.state().as_str().to_string()
    }

    /// The WebRTC pair carrying the session, as JSON: `{local, remote, rtt_ms}`, each end
    /// with `type`, `protocol`, `address`, `port` and, for TURN, `relay_protocol` and `url`.
    /// Undefined until a WebRTC channel has opened.
    pub fn path_detail(&self) -> Option<String> {
        self.s.path_detail().map(|v| v.to_string())
    }

    /// The STUN and TURN servers for this session, as JSON `{iceServers, turn}`, with
    /// fresh TURN credentials. The page uses it to check each TURN transport.
    pub async fn ice_servers(&self) -> Result<String, JsError> {
        let (servers, turn) = self.s.ice_servers().await.map_err(err)?;
        Ok(serde_json::json!({ "iceServers": servers, "turn": turn }).to_string())
    }

    /// The steps this session took, as JSON `[{at, from, to, label, kind}]`, oldest first:
    /// `at` in ms since the epoch; `from`/`to` one of "this", "worker", "stun", "turn",
    /// "peer". For the sequence diagram. Holds addresses: this device only.
    pub fn timeline(&self) -> String {
        serde_json::to_string(&self.s.timeline()).unwrap_or_else(|_| "[]".into())
    }

    /// This device's network (NAT kind, public address, ports), as JSON, or null.
    pub fn network(&self) -> String {
        serde_json::to_string(&self.s.network()).unwrap_or_else(|_| "null".into())
    }

    /// The other device's network as it told us over the session, as JSON, or null.
    pub fn peer_network(&self) -> String {
        serde_json::to_string(&self.s.peer_network()).unwrap_or_else(|_| "null".into())
    }

    /// Keep this device's network (the page's NAT check) and send it to the other device.
    /// `json` is `{nat, public, ports, cgnat, local, udp, side, notes}`.
    pub async fn share_network(&self, json: String) -> Result<(), JsError> {
        let info: crate::netinfo::NetInfo =
            serde_json::from_str(&json).map_err(|e| JsError::new(&format!("bad network info: {e}")))?;
        self.s.share_network(info).await;
        Ok(())
    }

    /// Every candidate of the latest WebRTC attempt, `{local: [...], remote: [...]}`, each
    /// `{type, protocol, address, port, related}`, as JSON, or null before the first.
    pub fn candidates(&self) -> String {
        self.s.candidates().to_string()
    }

    /// The latest attempt's candidate pairs with each end's address, as JSON.
    pub fn pairs_detail(&self) -> String {
        self.s.pairs_detail().to_string()
    }

    /// Try the direct route again now (call it when the page comes back to the foreground
    /// or the network changes). Does nothing while a direct path is up or being tried.
    pub async fn retry_direct(&self) {
        self.s.retry_direct().await;
    }
}

/// Largest file the page keeps in memory.
const MAX_BROWSER_FILE: u64 = 512 * 1024 * 1024;

fn file_info(h: &demo::FileHeader, received: u64, done: bool) -> js_sys::Object {
    let o = js_sys::Object::new();
    let set = |k: &str, v: JsValue| {
        let _ = js_sys::Reflect::set(&o, &k.into(), &v);
    };
    set("name", h.name.clone().into());
    set("size", (h.size as f64).into());
    set("received", (received as f64).into());
    set("done", done.into());
    set("speed_test", h.is_speed_test().into());
    o
}

async fn receive_file(
    send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
    on_file: Option<Function>,
) {
    let call = |o: &js_sys::Object| {
        if let Some(f) = &on_file {
            let _ = f.call1(&JsValue::NULL, o);
        }
    };
    let set = |o: &js_sys::Object, k: &str, v: JsValue| {
        let _ = js_sys::Reflect::set(o, &k.into(), &v);
    };
    let Ok(h) = demo::read_file_header(&mut recv).await else { return };
    let keep = !h.is_speed_test();
    if keep && h.size > MAX_BROWSER_FILE {
        let o = file_info(&h, 0, true);
        set(&o, "error", "too big for this page (512 MB at most)".into());
        call(&o);
        return;
    }
    call(&file_info(&h, 0, false));
    let res = demo::receive_file(send, recv, h.size, keep, |n| call(&file_info(&h, n, false))).await;
    match res {
        Ok((data, d)) => {
            let o = file_info(&h, h.size, true);
            set(&o, "ms", (d.as_secs_f64() * 1000.0).into());
            if keep {
                set(&o, "data", js_sys::Uint8Array::from(data.as_slice()).into());
            }
            call(&o);
        }
        Err(e) => {
            let o = file_info(&h, 0, true);
            set(&o, "error", format!("{e:#}").into());
            call(&o);
        }
    }
}

/// The library version, for debug reports.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// An SVG QR code for `text` (an invite link), so a phone can scan it.
#[wasm_bindgen]
pub fn qr_svg(text: String) -> Result<String, JsError> {
    crate::qr_svg(&text).map_err(err)
}

/// An invite this page made: devices pair with it (by its code or link) while the page is
/// open, until it's used up or expires. Keep `to_json()` to bring it back after a reload;
/// it holds the invite's secrets.
#[wasm_bindgen]
pub struct Hp2pInvite {
    inv: RefCell<crate::Invite>,
    lobby: RefCell<Option<crate::Lobby>>,
    opts: Options,
}

/// Make an invite: `uses` devices (0: any number), for `ttl_secs`, with `words` secret words.
#[wasm_bindgen]
pub async fn create_invite(worker: String, uses: u32, ttl_secs: f64, words: u32) -> Result<Hp2pInvite, JsError> {
    let o = opts(worker.clone(), None);
    let spec = crate::InviteSpec { uses, ttl: std::time::Duration::from_secs(ttl_secs.max(60.0) as u64), words: words as usize };
    let inv = crate::invite::create(&o, &spec).await.map_err(|e| reported(&worker, "invite.create", "pairing", e))?;
    Ok(Hp2pInvite { inv: RefCell::new(inv), lobby: RefCell::new(None), opts: o })
}

/// An invite saved with `to_json()`.
#[wasm_bindgen]
pub fn invite_from_json(json: String) -> Result<Hp2pInvite, JsError> {
    let inv: crate::Invite = serde_json::from_str(&json).map_err(|e| JsError::new(&e.to_string()))?;
    let o = opts(inv.worker.clone(), None);
    Ok(Hp2pInvite { inv: RefCell::new(inv), lobby: RefCell::new(None), opts: o })
}

#[wasm_bindgen]
impl Hp2pInvite {
    pub fn to_json(&self) -> String {
        serde_json::to_string(&*self.inv.borrow()).unwrap_or_default()
    }
    pub fn id(&self) -> u32 {
        self.inv.borrow().id
    }
    /// The code to write down or send: `4821-maple-otter-tiger-pearl-snow-river`.
    pub fn code(&self) -> String {
        self.inv.borrow().code()
    }
    /// The `#` fragment for a link (`i=<id>.<secret>`).
    pub fn fragment(&self) -> String {
        self.inv.borrow().fragment()
    }
    /// Unix seconds.
    pub fn expires_at(&self) -> f64 {
        self.inv.borrow().expires_at as f64
    }
    /// Devices it may still pair; -1 for no limit.
    pub fn uses_left(&self) -> i32 {
        self.inv.borrow().uses_left.map(|u| u as i32).unwrap_or(-1)
    }
    pub fn used(&self) -> u32 {
        self.inv.borrow().used
    }
    /// Whether it can still pair anyone.
    pub fn live(&self) -> bool {
        self.inv.borrow().live()
    }

    /// Wait for the next device to redeem it, and pair. Rejects when a try fails (a wrong
    /// code) or the invite has ended; call it again while `live()`. Save `to_json()` after
    /// each call: the counts change.
    pub async fn next(&self, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
        if !self.live() {
            return Err(JsError::new("this invite has ended"));
        }
        let mut lobby = self.lobby.borrow_mut().take().unwrap_or_else(|| crate::Lobby::new(&self.opts, &self.inv.borrow()));
        // Past a few wrong codes, knocks are ignored for a while (see `Invite::locked`).
        let knock = loop {
            match lobby.next().await {
                Ok(k) if !self.inv.borrow().may_answer() => {
                    drop(k);
                    if !self.live() {
                        break Err(anyhow::anyhow!("this invite has ended"));
                    }
                }
                other => break other,
            }
        };
        *self.lobby.borrow_mut() = Some(lobby);
        let knock = knock.map_err(err)?;
        let inv = self.inv.borrow().clone();
        let mut o = self.opts.clone();
        o.webrtc = webrtc.unwrap_or(true);
        let r = crate::invite::answer(&o, &inv, &knock).await;
        let done = {
            let mut i = self.inv.borrow_mut();
            i.record(&r);
            if r.is_ok() {
                if let Some(u) = i.uses_left.as_mut() {
                    *u = u.saturating_sub(1);
                }
            }
            !i.live()
        };
        if done {
            let _ = crate::invite::revoke(&self.opts, &self.inv.borrow().clone()).await;
        }
        match r {
            Ok(s) => Ok(wrap(s, on_event)),
            Err(e) => Err(reported(&self.opts.base(), "invite.answer", "pairing", e)),
        }
    }

    /// Withdraw it, here and on the Worker.
    pub async fn revoke(&self) -> Result<(), JsError> {
        self.inv.borrow_mut().uses_left = Some(0);
        self.lobby.borrow_mut().take();
        let inv = self.inv.borrow().clone();
        crate::invite::revoke(&self.opts, &inv).await.map_err(err)
    }
}

/// What the page passes to WebAuthn for security keys: `{prf_input, user_id, user_name}`
/// (strings; `user_id` is the credential's user handle as text). See [`crate::key`].
#[wasm_bindgen]
pub fn key_webauthn() -> String {
    serde_json::json!({
        "prf_input": crate::key::PRF_INPUT,
        "user_id": String::from_utf8_lossy(crate::key::USER_ID),
        "user_name": crate::key::USER_NAME,
    })
    .to_string()
}

/// The WebAuthn relying party id the Worker uses for security keys.
#[wasm_bindgen]
pub async fn key_rp_id(worker: String) -> Result<String, JsError> {
    crate::key::rp_id(&opts(worker, None)).await.map_err(err)
}

/// A security key's secret, as this page holds it for one visit (never stored).
#[wasm_bindgen]
pub struct Hp2pKey {
    id: crate::KeyIdentity,
}

/// From the 32 bytes WebAuthn's `prf` extension gave (`results.first`).
#[wasm_bindgen]
pub fn key_from_prf(worker: String, rp_id: String, prf: Vec<u8>) -> Result<Hp2pKey, JsError> {
    Ok(Hp2pKey { id: crate::KeyIdentity::from_prf(&worker, &rp_id, &prf).map_err(err)? })
}

#[wasm_bindgen]
impl Hp2pKey {
    /// The devices enrolled with the key, as JSON: `[{id, name, online, seen}]`.
    pub async fn devices(&self) -> Result<String, JsError> {
        let o = opts(self.id.worker.clone(), None);
        let list = crate::key::devices(&o, &self.id).await.map_err(|e| reported(&self.id.worker, "key.devices", "pairing", e))?;
        Ok(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
    }

    /// Pair with device `dev` of the key. `keep`: this page will keep the pairing (else
    /// the device forgets it once the page has been gone a while).
    pub async fn connect(&self, dev: String, keep: bool, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
        let o = opts(self.id.worker.clone(), webrtc);
        let s = crate::key::connect(o, &self.id, &dev, !keep).await.map_err(|e| reported(&self.id.worker, "key.connect", "pairing", e))?;
        Ok(wrap(s, on_event))
    }

    /// The group's public id (for display and tests).
    pub fn group(&self) -> String {
        self.id.group()
    }
}

// ---------- device groups (see crate::group) ----------

/// This browser's side of device groups: its group key, and its group once it has one.
/// A browser never makes a group or holds a root; it joins one a member offers, and a
/// security key touched here can sign it in.
#[wasm_bindgen]
pub struct Hp2pGroup {
    local: Rc<RefCell<crate::group::Local>>,
    worker: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct GroupSaved {
    key: String,
    #[serde(default)]
    membership: Option<crate::group::Membership>,
}

fn group_err(e: anyhow::Error) -> JsError {
    err(e)
}

/// From what `to_json()` gave last time (or "" for a browser that has none yet). `name`
/// is what other devices see this browser as ("" for "Chrome 158 on Mac" and the like).
#[wasm_bindgen]
pub fn group_from_json(worker: String, name: String, json: String) -> Result<Hp2pGroup, JsError> {
    let saved: Option<GroupSaved> = if json.trim().is_empty() { None } else { Some(serde_json::from_str(&json).map_err(|e| JsError::new(&e.to_string()))?) };
    let key = match saved.as_ref().and_then(|s| hex::decode(&s.key).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
        Some(b) => iroh::SecretKey::from_bytes(&b),
        None => iroh::SecretKey::generate(),
    };
    let name = if name.trim().is_empty() { crate::platform::device_description() } else { name };
    let local = crate::group::Local {
        membership: saved.and_then(|s| s.membership),
        key,
        name,
        browser: true,
        roots: vec![],
        auto: false,
        wants: true,
        worker: worker.clone(),
    };
    Ok(Hp2pGroup { local: Rc::new(RefCell::new(local)), worker })
}

#[wasm_bindgen]
impl Hp2pGroup {
    /// Everything to keep (it holds secrets: keep it like the pairings).
    pub fn to_json(&self) -> String {
        let l = self.local.borrow();
        serde_json::to_string(&GroupSaved { key: hex::encode(l.key.to_bytes()), membership: l.membership.clone() }).unwrap_or_default()
    }

    /// The group as JSON: `{group, me, certified, revoked, roots: [{id, label, kind}],
    /// members: [{member, name, browser}], revoked_count}`, or `null` with no group.
    pub fn status(&self) -> String {
        let l = self.local.borrow();
        let Some(m) = &l.membership else { return "null".into() };
        let Ok(st) = m.state() else { return "null".into() };
        let me = m.me().to_string();
        serde_json::json!({
            "group": st.group,
            "me": me,
            "certified": st.members.contains_key(&me),
            "revoked": st.revoked.contains_key(&me),
            "roots": st.roster.roots.iter().map(|r| serde_json::json!({"id": r.key.id(), "label": r.label, "kind": r.kind})).collect::<Vec<_>>(),
            "members": st.members.values().map(|c| serde_json::json!({"member": c.member, "device": crate::group::device_id(&c.member), "name": c.name, "browser": c.browser})).collect::<Vec<_>>(),
            "revoked_count": st.revoked.len(),
        })
        .to_string()
    }

    /// Swap group hellos on a session that just came up (call it for every session).
    /// Resolves to JSON `{outcome, member, name, not_member, error}`: `not_member` means the
    /// other device is out of the group (revoked): close the session and forget it.
    pub async fn hello(&self, session: &Hp2pSession) -> String {
        let mut local = self.local.borrow().clone_for_hello();
        let r = crate::group::exchange_on(&session.s, &mut local, None).await;
        self.adopt(local);
        match r {
            Ok((o, h)) => serde_json::json!({"outcome": format!("{o:?}").split([' ', '{']).next().unwrap_or(""), "member": h.member, "name": h.name}).to_string(),
            Err(e) => serde_json::json!({"not_member": crate::group::is_not_member(&e), "error": format!("{e:#}")}).to_string(),
        }
    }

    /// The group's devices on the Worker: JSON `[{id, name, online, seen}]`.
    pub async fn devices(&self) -> Result<String, JsError> {
        let m = self.local.borrow().membership.clone().ok_or_else(|| JsError::new("not in a group"))?;
        let list = crate::group::devices(&opts(self.worker.clone(), None), &m).await.map_err(group_err)?;
        Ok(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
    }

    /// Connect to member `dev` (an id from `devices()`), checking its cert.
    pub async fn connect(&self, dev: String, on_event: Function, webrtc: Option<bool>) -> Result<Hp2pSession, JsError> {
        let mut local = self.local.borrow().clone_for_hello();
        let r = crate::group::connect(opts(self.worker.clone(), webrtc), &mut local, &dev).await;
        self.adopt(local);
        let (s, _, _) = r.map_err(|e| reported(&self.worker, "group.connect", "pairing", e))?;
        Ok(wrap(s, on_event))
    }

    /// Sign this browser in with a security key that is a root of the group: the 32 bytes
    /// WebAuthn's `prf` gave. The root is derived here, used once and dropped.
    pub async fn admit_self(&self, prf: Vec<u8>) -> Result<(), JsError> {
        let root = crate::group::RootKey::from_prf(&prf).map_err(group_err)?;
        {
            let mut l = self.local.borrow_mut();
            let name = l.name.clone();
            let m = l.membership.as_mut().ok_or_else(|| JsError::new("not in a group"))?;
            let me = m.me().to_string();
            m.admit(&root, &me, &name, true).map_err(group_err)?;
        }
        self.sync().await
    }

    /// Merge the Worker's copy of the group and give it this browser's.
    pub async fn sync(&self) -> Result<(), JsError> {
        let Some(mut m) = self.local.borrow().membership.clone() else { return Ok(()) };
        crate::group::store_state(&opts(self.worker.clone(), None), &mut m).await.map_err(group_err)?;
        let mut local = self.local.borrow().clone_for_hello();
        local.membership = Some(m);
        self.adopt(local);
        Ok(())
    }

    /// Leave the group on this browser (a new group key, so it can be let in again).
    pub fn leave(&self) {
        let mut l = self.local.borrow_mut();
        l.membership = None;
        l.key = iroh::SecretKey::generate();
    }

    /// Whether `member` (a group key, hex) is revoked in this browser's view of the group.
    pub fn is_revoked(&self, member: String) -> bool {
        self.local.borrow().membership.as_ref().and_then(|m| m.state().ok()).is_some_and(|s| s.revoked.contains_key(&member))
    }
}

impl Hp2pGroup {
    /// Take what a hello taught a copy of this browser's state.
    fn adopt(&self, after: crate::group::Local) {
        let mut l = self.local.borrow_mut();
        match (l.membership.as_mut(), after.membership) {
            (Some(cur), Some(new)) if cur.group() == new.group() => {
                let _ = cur.merge(&new.bundle);
            }
            (None, Some(new)) => l.membership = Some(new),
            _ => {}
        }
        // Revoked: leave, with a new key.
        if l.membership.as_ref().is_some_and(|m| m.revoked()) {
            l.membership = None;
            l.key = iroh::SecretKey::generate();
        }
    }
}

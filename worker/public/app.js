// Demo page glue. All networking, pairing and encryption is the Rust library compiled to
// WebAssembly (pkg/hp2p.js); this file only draws the page, keeps saved pairings and
// builds the debug report.
import init, { host, join, reconnect, qr_svg, version, report_error, set_error_reports, create_invite, invite_from_json, key_webauthn, key_rp_id, key_from_prf, group_from_json } from "./pkg/hp2p.js";
import { createConnView } from "./conn-view.js";
import { checkNat, checkTurn } from "./netcheck.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};
const params = new URLSearchParams(location.search);
const WORKER = params.get("worker") ?? location.origin;
const STORE = "hp2p.pairings"; // plain JSON: only where the vault below can't be used
const INVITE_STORE = "hp2p.invites";
const GROUP_STORE = "hp2p.group";

// ---------- the vault: saved pairings and invites hold private keys ----------
// They're kept in localStorage encrypted with AES-GCM under a key that WebCrypto made
// non-extractable and IndexedDB keeps, so a copy of localStorage (a backup, a sync, a
// script that dumps it) gets ciphertext, and not even this page's own script can read the
// key out. Where IndexedDB or WebCrypto aren't there (some private windows, plain HTTP on
// another host) it falls back to plain localStorage, as before, and says so.
const SEALED = { [STORE]: "hp2p.vault.pairings", [INVITE_STORE]: "hp2p.vault.invites", [GROUP_STORE]: "hp2p.vault.group" };
let vaultKey = null;
let unreadable = false;
// In slices: a group's state is too big to spread into one call.
const b64 = (u8) => {
  let s = "";
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("hp2p", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const req = fn(tx.objectStore("keys"));
      tx.oncomplete = () => (open.result.close(), resolve(req.result));
      tx.onerror = () => (open.result.close(), reject(tx.error));
    };
  });
}
async function openVault() {
  try {
    if (!globalThis.indexedDB || !crypto?.subtle) return null;
    let key = await idb("readonly", (s) => s.get("vault"));
    if (!key) {
      key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      await idb("readwrite", (s) => s.put(key, "vault"));
      key = await idb("readonly", (s) => s.get("vault")); // make sure it really was kept
    }
    return key ?? null;
  } catch {
    return null;
  }
}
async function sealedRead(store) {
  if (vaultKey) {
    const blob = localStorage.getItem(SEALED[store]);
    if (blob) {
      try {
        const { iv, ct } = JSON.parse(blob);
        const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, vaultKey, unb64(ct));
        return JSON.parse(new TextDecoder().decode(pt));
      } catch {
        // Keep the blob aside rather than let the next save write over it: it may yet be
        // readable with the key it was sealed under (a restored profile, say).
        const aside = `${SEALED[store]}.unreadable`;
        if (!localStorage.getItem(aside)) localStorage.setItem(aside, blob);
        unreadable = true;
        log(`saved data couldn't be decrypted here (the browser's key store was cleared?); kept it aside as ${aside}`);
        return [];
      }
    }
  }
  try {
    return JSON.parse(localStorage.getItem(store) ?? "[]");
  } catch {
    return [];
  }
}
const writes = {};
function sealedWrite(store, value) {
  // Writes go in order, so a slow encryption never lands after a newer one.
  writes[store] = (writes[store] ?? Promise.resolve()).then(async () => {
    if (vaultKey) {
      try {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, vaultKey, new TextEncoder().encode(JSON.stringify(value)));
        localStorage.setItem(SEALED[store], JSON.stringify({ v: 1, iv: b64(iv), ct: b64(new Uint8Array(ct)) }));
        localStorage.removeItem(store); // a plain copy from before the vault
        return;
      } catch {}
    }
    localStorage.setItem(store, JSON.stringify(value));
  });
  return writes[store];
}
let PAIRS = [];
let INVITES = [];

// Errors the library doesn't catch itself go to the Worker's error log too (code, a short
// message and the recent log lines; no addresses, codes or keys). ?noreports=1 turns it off.
let wasmReady = false;
const reportPageError = (code, msg) => {
  if (!wasmReady || params.has("noreports")) return;
  try {
    report_error(WORKER, code, "page", String(msg ?? "").slice(0, 300));
  } catch {}
};
addEventListener("error", (e) => reportPageError("page.error", `${e.message} at ${(e.filename ?? "").split("/").pop()}:${e.lineno}`));
addEventListener("unhandledrejection", (e) => reportPageError("page.rejection", e.reason?.message ?? e.reason));

const ROUTE_LABEL = {
  "relay-websocket": "Relay",
  "relay-polling": "Relay (polling)",
  "iroh-direct-udp": "Direct UDP",
  none: "–",
};

// ---------- state ----------

let session = null;
let t0 = 0; // performance.now() when connecting started
let lastReport = null;
const events = [];
const pings = [];
const transfers = [];
let options = { webrtc: true };
// Steps this page took itself (pairing, the network checks), for the sequence diagram,
// beside the library's own (session.timeline()).
const pageSteps = [];
const pageStep = (from, to, label, kind) => {
  pageSteps.push({ at: Date.now(), from, to, label, kind });
  if (pageSteps.length > 100) pageSteps.splice(20, 1);
};
let netThis = null; // this browser's network, from checkNat()
let turnCheck = null; // {at, rows, running}
let peerAddrs = null;
let lastPath = null;

const ms = (x) => (x == null ? "–" : x < 1000 ? `${Math.round(x)} ms` : `${(x / 1000).toFixed(2)} s`);
const bytes = (n) =>
  n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KB` : `${(n / (1 << 20)).toFixed(1)} MB`;
const rate = (n, millis) => {
  if (!millis) return "";
  const mbit = (n * 8) / 1e6 / (millis / 1000);
  const mbyte = n / (1 << 20) / (millis / 1000);
  return `${mbyte.toFixed(1)} MB/s · ${mbit.toFixed(0)} Mbit/s`;
};

function toast(m) {
  const t = $("toast");
  t.textContent = m;
  t.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => (t.hidden = true), 2200);
}

function log(m) {
  const at = t0 ? performance.now() - t0 : 0;
  events.push({ t_ms: Math.round(at), text: String(m) });
  const pre = $("log");
  pre.textContent += `+${String(Math.round(at)).padStart(6)} ms  ${m}\n`;
  pre.scrollTop = 1e9;
  $("eventCount").textContent = `(${events.length})`;
}

// The badge in the top bar. `state` is the library's connection state ("relay",
// "upgrading", "direct", "turn", "relay-only", "closed") or one of this page's own
// ("idle", "pairing", "connecting", "error").
function setStatus(state, text) {
  $("status").dataset.state = state;
  $("statusText").textContent = text;
  const step = (k, s) => (document.querySelector(`#steps [data-k=${k}]`).dataset.s = s);
  const pre = { idle: "doing", pairing: "doing", connecting: "doing", error: "fail" };
  if (state in pre) {
    step("pair", state === "connecting" ? "done" : pre[state]);
    step("relay", state === "connecting" ? "doing" : "todo");
    step("direct", "todo");
    return;
  }
  step("pair", "done");
  step("relay", state === "closed" ? "todo" : "done");
  step(
    "direct",
    !options.webrtc ? "skip" : { upgrading: "doing", direct: "done", turn: "done", "relay-only": "fail" }[state] ?? "todo",
  );
}

const STATE_TEXT = {
  relay: "On the relay",
  upgrading: "On the relay · trying direct",
  direct: "Direct",
  turn: "Via TURN",
  "relay-only": "Relay only",
  closed: "Disconnected",
};
const STATE_SHORT = { relay: "relay", upgrading: "trying direct", direct: "direct", turn: "TURN", "relay-only": "relay only", closed: "closed" };

// Which ladder rows are in use right now. iroh sees WebRTC as one route; the report's
// webrtc-direct and webrtc-turn rows say which kind carried it.
function inUse(report, route) {
  if (route === "webrtc") {
    const r = Object.fromEntries(report.routes.map((x) => [x.route, x]));
    if (r["webrtc-direct"]?.state === "ok") return ["webrtc-direct"];
    if (r["webrtc-turn"]?.state === "ok" && r["webrtc-direct"]?.state === "blocked") return ["webrtc-turn"];
    return ["webrtc-direct", "webrtc-turn"].filter((id) => r[id] && r[id].state !== "failed");
  }
  return [route];
}

function routeName(report, route) {
  if (route !== "webrtc") return ROUTE_LABEL[route] ?? route;
  const use = inUse(report, route);
  return use.length === 1 && use[0] === "webrtc-turn" ? "WebRTC via TURN" : use.length === 1 ? "Direct WebRTC" : "WebRTC";
}

function updateStats(report, route, rtt) {
  $("sRoute").textContent = routeName(report, route);
  $("sRouteRtt").textContent = rtt != null ? `path rtt ${rtt.toFixed(1)} ms` : " ";
  $("sFirst").textContent = ms(report.first_byte_ms);
  $("sUpgrade").textContent = report.upgrade_ms != null ? ms(report.upgrade_ms) : options.webrtc ? "–" : "off";
  $("sUpgradeHint").textContent =
    report.upgrade_ms != null ? `to ${routeName(report, report.selected)}` : options.webrtc ? "to a direct path" : "staying on the relay";
}

// The state badge, the steps so far, and what ICE found.
function updateState(report) {
  const state = (session.state?.() ?? report.state) || "relay";
  let text = STATE_TEXT[state] ?? state;
  if (state === "direct") text = `Direct · ${routeName(report, session.route())}`;
  if (state === "relay-only" && report.webrtc_attempts) text += ` · ${report.webrtc_attempts} tr${report.webrtc_attempts > 1 ? "ies" : "y"}`;
  setStatus(state, text);
  $("retryBtn").hidden = !options.webrtc || !(state === "relay-only" || state === "relay");
}

function refresh() {
  if (!session) return;
  let report;
  try {
    report = JSON.parse(session.report_json());
  } catch {
    return;
  }
  lastReport = report;
  const route = session.route();
  const rtt = session.route_rtt_ms();
  updateStats(report, route, rtt);
  updateState(report);
  updatePath(report);
  updatePeerAddrs();
  drawView();
  if (session.state?.() === "closed") {
    resume("the session closed");
    return;
  }
  // Keep the saved pairing current: the other device's description arrives a moment after
  // connecting, and the route changes as the session climbs.
  try {
    const rec = JSON.parse(session.pair_record());
    const key = `${rec.peer_device}|${rec.last_route}|${rec.last_state}`;
    if (key !== refresh.saved) {
      refresh.saved = key;
      if (sessionKeep) savePairing(rec);
      if (rec.peer_device) $("peerDevice").textContent = ` (${rec.peer_device})`;
    }
  } catch {}
}

// The winning pair: each side's candidate type, protocol, address and port, and the TURN
// transport when TURN carries it. Shown only on this page and in the debug report.
const CAND_NAME = { host: "local", srflx: "public (STUN)", prflx: "public (seen by peer)", relay: "TURN" };
function endText(c) {
  if (!c) return "?";
  const via = c.type === "relay" && c.relay_protocol ? ` via ${c.relay_protocol}` : "";
  return `${CAND_NAME[c.type] ?? c.type ?? "?"} ${c.protocol ?? ""} ${c.address ?? "?"}:${c.port ?? "?"}${via}`.replace(/\s+/g, " ");
}

async function updatePeerAddrs() {
  const s = session;
  if (!s?.peer_addrs || Date.now() - (updatePeerAddrs.at ?? 0) < 3000 || updatePeerAddrs.busy) return;
  updatePeerAddrs.at = Date.now();
  updatePeerAddrs.busy = true;
  try {
    peerAddrs = JSON.parse(await s.peer_addrs());
  } catch {
    peerAddrs = null;
  }
  updatePeerAddrs.busy = false;
}

function updatePath(report) {
  const sel = report.selected;
  let p = null;
  if (sel === "webrtc" || sel === "webrtc-direct" || sel === "webrtc-turn") {
    try {
      p = JSON.parse(session.path_detail?.() ?? "null");
    } catch {}
  }
  lastPath = p;
  if (!p || !p.local) {
    $("pathLine").hidden = true;
    return;
  }
  const turn = report.turn_transport;
  $("pathLine").textContent = `This device ${endText(p.local)}  ⇄  other device ${endText(p.remote)}${turn && p.local.type !== "relay" ? ` · TURN on the other side` : ""}`;
  $("pathLine").hidden = false;
}

// ---------- the Connection page: Summary, Sequence, Traffic, Log ----------

const json = (f, fallback) => {
  try {
    return f ? JSON.parse(f()) : fallback;
  } catch {
    return fallback;
  }
};
const VIEW_TABS = ["summary", "sequence", "traffic", "log"];
let view = params.get("view") === "connection" ? "connection" : "home";
const connView = createConnView($("connView"), {
  logEl: (() => {
    const w = $("logWrap");
    w.hidden = false;
    return w;
  })(),
  onRetry: () => retryDirect("button"),
  onCheckNetwork: () => runNatCheck(true),
  onCheckTurn: () => runTurnCheck(),
  onCopyReport: () => copy(JSON.stringify(debugReport(), null, 2), "Debug report copied"),
  onTab: (tab) => setView("connection", tab),
});

// What the views draw, from the session and this page's own checks.
function snapshot() {
  const s = session;
  const report = s ? lastReport : null;
  const last = transfers.filter((t) => t.finished && t.ms && t.size > 256 * 1024).at(-1);
  const sorted = [...pings].sort((a, b) => a - b);
  let steps = [...pageSteps];
  if (s?.timeline) steps = steps.concat(json(() => s.timeline(), []));
  let peerDevice = null;
  try {
    peerDevice = s ? JSON.parse(s.pair_record()).peer_device ?? null : null;
  } catch {}
  return {
    state: s ? session.state?.() ?? report?.state : "idle",
    route: s?.route() ?? null,
    rtt_ms: s?.route_rtt_ms() ?? null,
    report,
    path: lastPath,
    timeline: steps,
    net: { this: (s?.network && json(() => s.network(), null)) ?? netThis, peer: s?.peer_network ? json(() => s.peer_network(), null) : null },
    candidates: s?.candidates ? json(() => s.candidates(), null) : null,
    pairs: s?.pairs_detail ? json(() => s.pairs_detail(), []) : [],
    peerAddrs,
    turn: turnCheck,
    devices: { this: null, peer: peerDevice },
    worker: WORKER,
    rate: last ? { text: rate(last.size, last.ms).split(" · ")[0], hint: `${bytes(last.size)} ${last.dir === "out" ? "sent" : "received"} in ${ms(last.ms)}` } : null,
    ping_ms: pings.length ? { last: pings.at(-1), median: sorted[sorted.length >> 1] } : null,
  };
}

function drawView(force) {
  if (view !== "connection") return;
  const now = Date.now();
  if (!force && now - (drawView.at ?? 0) < 900) return;
  drawView.at = now;
  connView.update(snapshot());
}

// Home or the Connection page, without reloading (the session lives in this page).
function setView(v, tab) {
  view = v;
  const conn = v === "connection";
  for (const id of ["pairCard", "connCard", "tryCard"]) $(id).hidden = conn;
  $("connView").hidden = !conn;
  document.body.classList.toggle("view-connection", conn);
  for (const a of document.querySelectorAll(".tabs [data-view]")) {
    if (a.dataset.view === v) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const q = new URLSearchParams(location.search);
  if (conn) {
    q.set("view", "connection");
    tab = VIEW_TABS.includes(tab) ? tab : connView.tab ?? q.get("tab") ?? "summary";
    if (tab === "summary") q.delete("tab");
    else q.set("tab", tab);
    connView.show(tab);
  } else {
    q.delete("view");
    q.delete("tab");
  }
  const qs = q.toString();
  history.replaceState(null, "", `${location.pathname}${qs ? `?${qs}` : ""}${location.hash}`);
  activity();
  drawView(true);
}
for (const a of document.querySelectorAll(".tabs [data-view], #detailsLink")) {
  a.onclick = (e) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey) return;
    e.preventDefault();
    setView(a.dataset.view ?? "connection");
    scrollTo(0, 0);
  };
}

// This browser's NAT: one peer connection, two STUN ports. Shared with the other device
// over the session, so its page can show both sides.
async function runNatCheck(byHand) {
  if (runNatCheck.busy) return;
  runNatCheck.busy = true;
  pageStep("this", "stun", "NAT check · binding requests to two STUN ports from one local port", "stun");
  try {
    netThis = await checkNat();
    const ports = netThis.ports.length ? ` · ports ${netThis.ports.join(", ")}` : "";
    pageStep("stun", "this", netThis.public ? `you are ${netThis.public}${ports} · NAT ${netThis.nat}` : `no answer · ${netThis.nat}`, netThis.udp ? "stun" : "blocked");
    log(`network check: NAT ${netThis.nat}${netThis.public ? `, public ${netThis.public}` : ""}${ports}`);
    if (session?.share_network) await session.share_network(JSON.stringify(netThis)).catch(() => {});
    if (byHand) toast(`NAT: ${netThis.nat}`);
  } catch (e) {
    log(`network check failed: ${e.message ?? e}`);
  } finally {
    runNatCheck.busy = false;
    drawView(true);
  }
}

// Each TURN URL on its own: which transports and ports this network lets out.
async function runTurnCheck() {
  if (!session?.ice_servers || turnCheck?.running) return;
  const s = session;
  turnCheck = { at: null, rows: turnCheck?.rows ?? [], running: true };
  drawView(true);
  try {
    const cfg = JSON.parse(await s.ice_servers());
    const rows = [];
    pageStep("this", "turn", "TURN check · allocate on each URL on its own", "turn");
    turnCheck.rows = rows;
    await checkTurn(cfg.iceServers, {
      onRow: (r) => {
        if (!rows.includes(r)) rows.push(r);
        drawView(true);
      },
    });
    const ok = rows.filter((r) => r.ok);
    pageStep("turn", "this", `${ok.length} of ${rows.length} TURN URLs work${ok.length ? `: ${ok.map((r) => `${r.transport} ${r.port}`).join(", ")}` : ""}`, ok.length ? "turn" : "blocked");
    log(`TURN check: ${rows.map((r) => `${r.transport} ${r.port} ${r.ok ? "ok" : `no (${r.reason})`}`).join(", ")}`);
    turnCheck = { at: Date.now(), rows, running: false };
  } catch (e) {
    log(`TURN check failed: ${e.message ?? e}`);
    turnCheck = { ...turnCheck, running: false };
  }
  drawView(true);
}

// Coming back to the page, or a network change, is a good moment to try direct again.
function retryDirect(why) {
  if (!session?.retry_direct) return;
  log(`asking to try direct again (${why})`);
  session.retry_direct().catch(() => {});
}
addEventListener("online", () => retryDirect("network came back"));
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") retryDirect("page came back");
});
navigator.connection?.addEventListener?.("change", () => retryDirect("network changed"));
$("retryBtn").onclick = () => retryDirect("button");

// ---------- ping ----------

// Ping fast (every half second) while someone is looking: the first minute after a tap or
// a key, with Details open, or during a transfer. Otherwise every 30 s, and not at all while
// the tab is hidden. Over the relay every ping wakes its Durable Object, so an idle page
// lets it sleep; the session itself stays up on QUIC's own keepalive.
const FAST_PING_MS = 500;
const IDLE_PING_MS = 30000;
let lastActive = Date.now();
let wakePing = null;
const pingNap = (ms) =>
  new Promise((r) => {
    const t = setTimeout(r, ms);
    wakePing = () => (clearTimeout(t), (wakePing = null), r());
  });
function activity() {
  const idle = !pingBusy();
  lastActive = Date.now();
  if (idle) wakePing?.();
}
for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) addEventListener(ev, activity, { passive: true });
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && activity());
function pingBusy() {
  return (
    Date.now() - lastActive < 60000 ||
    view === "connection" ||
    transfers.some((t) => !t.finished && !t.error)
  );
}

async function pingLoop(s) {
  while (session === s) {
    if (document.visibilityState === "hidden") {
      await pingNap(60000);
      continue;
    }
    try {
      const v = await s.ping();
      heard();
      pings.push(Math.round(v * 10) / 10);
      if (pings.length > 60) pings.shift();
      const sorted = [...pings].sort((a, b) => a - b);
      $("sPing").textContent = `${v.toFixed(1)} ms`;
      $("sPing").title = `median ${sorted[sorted.length >> 1].toFixed(1)} ms over the last ${pings.length}${
        pingBusy() ? "" : "; idle, so pinging every 30 s"
      }`;
      const max = Math.max(...pings, 1);
      $("sparkLine").setAttribute(
        "points",
        pings.map((p, i) => `${(i / 59) * 100},${23 - (p / max) * 21}`).join(" "),
      );
    } catch (e) {
      $("sPing").textContent = "failed";
      log(`ping: ${e.message ?? e}`);
      await pingNap(1000);
    }
    await pingNap(pingBusy() ? FAST_PING_MS : IDLE_PING_MS);
  }
}

// ---------- last heard ----------
// When the other device last answered (a ping, a message or a file). Shown under the status
// once it's been quiet for a while or the session dropped, and kept with the saved pairing.
let lastHeard = 0;
let lastPeer = null;
function heard() {
  const now = Date.now();
  lastHeard = now;
  if (lastPeer && now - (heard.saved ?? 0) > 30000) {
    heard.saved = now;
    const all = pairings();
    const p = all.find((x) => x.rec.peer === lastPeer);
    if (p) {
      p.seen = now;
      storePairings(all);
    }
  }
}
const sinceShort = (t) => {
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60 ? `${s % 60} s ` : ""}ago`;
  return ago(t);
};
function drawSeen() {
  const line = $("seenLine");
  const st = $("status").dataset.state;
  const dropped = ["connecting", "error", "closed"].includes(st);
  const quiet = Date.now() - lastHeard > Math.max(45000, pingBusy() ? 0 : IDLE_PING_MS + 15000);
  const show = !!lastHeard && !!lastPeer && (dropped || quiet);
  line.hidden = !show;
  if (!show) return;
  const p = pairings().find((x) => x.rec.peer === lastPeer);
  line.textContent = `Last heard from ${p?.name ?? "the other device"} ${sinceShort(lastHeard)}`;
}
setInterval(drawSeen, 1000);

// ---------- pairing ----------

function pairings() {
  return PAIRS.map((p) => ({ ...p }));
}
function storePairings(all) {
  PAIRS = all;
  sealedWrite(STORE, all);
}
// Keep a pairing (newest first). A name given here wins; otherwise the saved name stays,
// or the other device's own description ("Safari 26 on iPhone") is used.
function savePairing(rec, name) {
  const old = pairings().find((p) => p.rec.peer === rec.peer);
  const all = pairings().filter((p) => p.rec.peer !== rec.peer);
  const auto = (r) => r.peer_device ?? `Device ${r.peer.slice(0, 8)}`;
  const keep = old && !old.auto ? old.name : null;
  const finalName = name ?? keep ?? auto(rec);
  all.unshift({ name: finalName, auto: !name && !keep, rec, last: Date.now() });
  storePairings(all.slice(0, 20));
}

const ago = (t) => {
  if (!t) return "never";
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 14) return `${Math.round(s / 86400)} days ago`;
  return new Date(t).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
};
const LAST_HOW = { direct: "direct", turn: "via TURN", relay: "on the relay", "relay-only": "on the relay", upgrading: "on the relay" };

// What a saved pairing shows: what the other device is, when it last connected and how,
// and when it was paired.
function pairingDetails(p) {
  const r = p.rec;
  const what = r.peer_device ?? (r.peer_is_browser ? "a browser" : "the hp2p app");
  const last = r.last_connected_at ? r.last_connected_at * 1000 : p.last;
  const how = r.last_state ? LAST_HOW[r.last_state] ?? r.last_state : r.last_route ? ROUTE_LABEL[r.last_route] ?? r.last_route : null;
  const bits = [what, `last connected ${ago(last)}${how ? `, ${how}` : ""}`];
  if (p.seen && p.seen > last + 60000) bits.push(`last heard ${ago(p.seen)}`);
  if (r.paired_at) bits.push(`paired ${ago(r.paired_at * 1000)}`);
  bits.push(r.role === "host" ? "you showed the code or invite" : "you typed the code");
  return bits.join(" · ");
}
function renderSaved() {
  const all = pairings();
  $("savedWrap").hidden = all.length === 0 || !!session;
  const ul = $("saved");
  ul.textContent = "";
  for (const p of all) {
    const li = el("li");
    const who = el("div");
    who.append(el("span", null, p.name), el("span", "muted small mono", `  ${p.rec.peer.slice(0, 8)}`));
    who.append(el("div", "muted small", pairingDetails(p)));
    const go = el("button", "small", "Reconnect");
    go.onclick = () => {
      start.how = "reconnect with the saved pairing (pinned keys)";
      start(() => reconnect("", JSON.stringify(p.rec), log, options.webrtc), p.auto ? undefined : p.name);
    };
    const rm = el("button", "ghost small", "Forget");
    rm.onclick = () => {
      storePairings(pairings().filter((x) => x.rec.peer !== p.rec.peer));
      renderSaved();
    };
    const btns = el("div", "row");
    btns.append(go, rm);
    li.append(who, btns);
    ul.append(li);
  }
}

function busy(on) {
  for (const id of ["hostBtn", "joinBtn", "codeIn", "noWebrtc", "keyBtn"]) $(id).disabled = on;
  $("saved").querySelectorAll("button").forEach((b) => (b.disabled = on));
}

async function start(connect, name, keep = true) {
  options = { webrtc: !$("noWebrtc").checked };
  busy(true);
  $("pairError").hidden = true;
  t0 = performance.now();
  setStatus("connecting", "Connecting to the relay");
  log(`connecting through ${WORKER}${options.webrtc ? "" : " (relay only)"}`);
  pageStep("this", "this", `start · ${start.how ?? "pairing"}`, "note");
  try {
    session = await connect();
  } catch (e) {
    const msg = e.message ?? String(e);
    log(`failed: ${msg}`);
    $("pairError").textContent = `Couldn't connect: ${msg}`;
    $("pairError").hidden = false;
    $("hosting").hidden = true;
    $("pairStart").hidden = false;
    setStatus("error", "Not connected");
    pageStep("this", "worker", `couldn't connect: ${msg}`, "blocked");
    drawView(true);
    busy(false);
    return;
  }
  attach(session, name, keep);
}

// Wire a connected session into the page (a new pairing, a saved one, or a reconnect).
// `keep` false: a visit through a security key, which this browser doesn't save.
let sessionKeep = true;
function attach(s, name, keep = true) {
  session = s;
  sessionKeep = keep;
  const rec = JSON.parse(session.pair_record());
  if (keep) savePairing(rec, name);
  history.replaceState(null, "", location.pathname + location.search); // drop the used code
  $("pairStart").hidden = $("hosting").hidden = $("savedWrap").hidden = $("groupWrap").hidden = true;
  $("pairedInfo").hidden = false;
  $("peer").textContent = session.peer().slice(0, 16);
  if (lastPeer !== rec.peer) lastHeard = 0;
  lastPeer = rec.peer;
  heard();
  $("closeBtn").hidden = false;
  $("tryCard").dataset.live = "true";
  document.body.classList.add("live");
  session.serve(onChat, onFile);
  if (keep) groupHello(session, rec);
  pingLoop(session);
  // Find this network's NAT kind and tell the other device (it shows both sides).
  if (netThis && session.share_network) session.share_network(JSON.stringify(netThis)).catch(() => {});
  else setTimeout(() => session === s && runNatCheck(false), 1500);
  refresh();
  clearInterval(refresh.timer);
  refresh.timer = setInterval(refresh, 250);
}

// ---------- staying connected ----------
// The session itself survives two minutes of silence (a locked phone, a network switch).
// If it ends anyway, reconnect from the saved pairing for up to 15 minutes, sooner when the
// page comes back or the network returns.
const RESUME_FOR_MS = 15 * 60 * 1000;
let userClosed = false;
let wakeResume = null;
const nap = (ms) =>
  new Promise((r) => {
    const t = setTimeout(r, ms);
    wakeResume = () => (clearTimeout(t), r());
  });
async function resume(why) {
  if (resume.on || userClosed || !session) return;
  resume.on = true;
  const old = session;
  let rec;
  try {
    rec = old.pair_record();
  } catch {
    resume.on = false;
    return;
  }
  session = null;
  clearInterval(refresh.timer);
  // The other device came back on a new connection (its page reloaded, its app restarted):
  // carry on with that one at once.
  const next = old.take_newer?.(log);
  if (next) {
    log("the other device reconnected");
    resume.on = false;
    attach(next, undefined, sessionKeep);
    return;
  }
  old.close().catch(() => {});
  const until = Date.now() + RESUME_FOR_MS;
  let wait = 1000;
  log(`connection lost (${why}); reconnecting for up to 15 minutes`);
  while (Date.now() < until && !userClosed) {
    setStatus("connecting", "Reconnecting");
    try {
      const s = await reconnect("", rec, log, options.webrtc);
      log("reconnected");
      resume.on = false;
      attach(s, undefined, sessionKeep);
      return;
    } catch (e) {
      log(`reconnect failed: ${e.message ?? e}; next try in ${Math.round(wait / 1000)} s`);
    }
    await nap(wait);
    wait = Math.min(wait * 2, 30000);
  }
  resume.on = false;
  setStatus("error", "Disconnected");
  log("gave up reconnecting; tap the saved pairing to try again");
  $("pairStart").hidden = false;
  renderSaved();
  renderGroup();
}
const nudgeResume = () => wakeResume?.();
addEventListener("online", nudgeResume);
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && nudgeResume());

// One-line installer for Linux: installs the app, starts it on this Worker and pairs.
const INSTALL_URL = params.get("install") ?? "https://hp2p-dist.csbaird.workers.dev/hp2p/install.sh";
const linuxLine = (code) =>
  `curl -fsSL ${INSTALL_URL} | ${WORKER === "https://hp2p.csbaird.com" ? "" : `HP2P_WORKER=${WORKER} `}sh -s -- pair${code ? ` ${code}` : ""}`;
$("linuxHost").textContent = linuxLine();
for (const b of document.querySelectorAll("[data-copy]")) b.onclick = () => copy($(b.dataset.copy).textContent, "Command copied");

$("hostBtn").onclick = () => {
  start.how = "show a code";
  start(() =>
    host(
      WORKER,
      (code, fragment) => {
        const link = `${location.origin}${location.pathname}${location.search}#${fragment}`;
        $("code").textContent = code;
        $("link").href = link;
        $("link").textContent = link.replace(/^https?:\/\//, "");
        $("qr").innerHTML = qr_svg(link); // SVG made by the library from our own link
        $("copyLink").onclick = () => copy(link, "Link copied");
        $("linuxJoin").textContent = linuxLine(code);
        $("pairStart").hidden = true;
        $("hosting").hidden = false;
        setStatus("pairing", "Waiting for the other device");
        log("showing a pairing code");
        pageStep("this", "worker", "claim a pairing slot · show the code", "relay");
      },
      log,
      options.webrtc,
    ),
  );
};
$("joinForm").onsubmit = (e) => {
  e.preventDefault();
  const code = $("codeIn").value.trim().toLowerCase();
  if (code) {
    start.how = "join with a code";
    start(() => join(WORKER, code, log, options.webrtc));
    pageStep("this", "worker", "join · PAKE messages through the mailbox (it can't read them)", "relay");
  }
};
// ---------- security keys ----------
// The key's PRF (WebAuthn's prf extension; hmac-secret on the key) gives the same 32 bytes
// here as in the hp2p app. The library derives everything from them; the page holds them
// for this visit only. See crates/hp2p/src/key.rs.

const te = new TextEncoder();
const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));
let keyRp = null;
let theKey = null; // Hp2pKey, for this visit
async function rpId() {
  keyRp ??= params.get("rp") ?? (await key_rp_id(WORKER));
  return keyRp;
}
function keyError(e) {
  const m = e?.name === "NotAllowedError"
    ? "The key didn't answer (cancelled, timed out, or it has no hp2p credential for this site yet: Set up a key)."
    : e?.name === "SecurityError"
      ? `This page can't use security keys for ${keyRp} (the site has to be ${keyRp} or under it).`
      : e?.message ?? String(e);
  $("pairError").textContent = m;
  $("pairError").hidden = false;
  log(`security key: ${m}`);
}
const webauthn = () => JSON.parse(key_webauthn());

async function touchKey() {
  return key_from_prf(WORKER, keyRp, await touchKeyPrf());
}
async function touchKeyPrf() {
  if (!window.PublicKeyCredential || !navigator.credentials) throw new Error("This browser can't use security keys.");
  const k = webauthn();
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId: await rpId(),
      userVerification: "required",
      allowCredentials: [],
      timeout: 120000,
      extensions: { prf: { eval: { first: te.encode(k.prf_input) } } },
    },
  });
  const out = cred.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error("This browser didn't get a secret from the key (no PRF support). Try Chrome, Edge or Firefox, or the hp2p app.");
  return new Uint8Array(out);
}

async function showKeyDevices() {
  const list = JSON.parse(await theKey.devices());
  $("keyWrap").hidden = false;
  $("keySetup").hidden = true;
  $("keyDevices").hidden = false;
  const ul = $("keyList");
  ul.textContent = "";
  $("keyNote").textContent = list.length
    ? "Devices enrolled with this key. Connecting pairs this browser with one, end to end: the Worker can't."
    : "No devices have enrolled with this key yet: run `hp2p key enroll` on one.";
  for (const d of list) {
    const li = el("li");
    const who = el("div");
    const status = d.online ? "online" : `offline · last seen ${ago(d.seen * 1000)}`;
    who.append(el("span", null, d.name ?? "(a device)"), el("div", "muted small", d.app ? `${d.app} · ${status} · open it from its own page` : status));
    const go = el("button", "small", "Connect");
    go.disabled = !d.online || !!d.app;
    go.onclick = () => {
      const keep = $("keyKeep").checked;
      $("keyWrap").hidden = true;
      start(() => theKey.connect(d.id, keep, log, options.webrtc), d.name ?? undefined, keep);
    };
    li.append(who, go);
    ul.append(li);
  }
}

$("keyBtn").onclick = async () => {
  $("pairError").hidden = true;
  $("keyBtn").disabled = true;
  try {
    setStatus("pairing", "Touch your security key");
    theKey = await touchKey();
    log("security key: got its secret");
    await showKeyDevices();
    setStatus("idle", "Not connected");
  } catch (e) {
    setStatus("idle", "Not connected");
    keyError(e);
  } finally {
    $("keyBtn").disabled = false;
  }
};
$("keySetupLink").onclick = (e) => {
  e.preventDefault();
  $("keyWrap").hidden = false;
  $("keyDevices").hidden = true;
  $("keySetup").hidden = false;
};
$("keyMake").onclick = async () => {
  $("pairError").hidden = true;
  $("keyMake").disabled = true;
  try {
    const k = webauthn();
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: randomBytes(32),
        rp: { id: await rpId(), name: "hp2p" },
        user: { id: te.encode(k.user_id), name: k.user_name, displayName: k.user_name },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: { authenticatorAttachment: "cross-platform", residentKey: "required", requireResidentKey: true, userVerification: "required" },
        hints: ["security-key"],
        timeout: 120000,
        extensions: { prf: {} },
      },
    });
    if (cred.getClientExtensionResults().prf?.enabled === false) {
      throw new Error("This key can't make secrets (no hmac-secret), so it can't be used with hp2p.");
    }
    toast("Key set up");
    theKey = await touchKey();
    await showKeyDevices();
  } catch (e) {
    keyError(e);
  } finally {
    $("keyMake").disabled = false;
  }
};

// ---------- device groups ----------
// Pair once with a device of your group and every device in it trusts this browser (see
// crates/hp2p/src/group.rs). On every connection the two swap a group hello: a member that
// holds a root signs this browser in; one without hands over the group, and a security key
// that is a root of it signs this browser in here. A revoked device is dropped everywhere.

let GROUP = null; // Hp2pGroup
window.hp2pGroupStatus = () => GROUP?.status() ?? "null"; // for tests and the console
function saveGroup() {
  if (GROUP) sealedWrite(GROUP_STORE, GROUP.to_json());
}
async function groupHello(s, rec) {
  if (!GROUP) return;
  const r = JSON.parse(await GROUP.hello(s));
  saveGroup();
  if (r.not_member) {
    log(`group: ${r.error}; forgetting this pairing`);
    toast("That device was revoked from your group");
    storePairings(pairings().filter((p) => p.rec.peer !== rec.peer));
    userClosed = true;
    s.close().catch(() => {});
    return;
  }
  if (r.error) return log(`group: ${r.error}`);
  // Pin the other device's group key: if the group revokes it, this pairing goes too.
  const all = pairings();
  const p = all.find((x) => x.rec.peer === rec.peer);
  if (p && !p.member) {
    p.member = r.member;
    storePairings(all);
  }
  if (r.outcome && r.outcome !== "Nothing" && r.outcome !== "Synced") log(`group: ${r.outcome.toLowerCase()} (${r.name})`);
  renderGroup();
}
async function renderGroup() {
  if (!GROUP) return;
  const st = JSON.parse(GROUP.status());
  $("groupWrap").hidden = !st || !!session;
  if (!st) return;
  // Pairings with devices the group revoked go.
  const kept = pairings().filter((p) => !(p.member && GROUP.is_revoked(p.member)));
  if (kept.length !== PAIRS.length) {
    storePairings(kept);
    renderSaved();
  }
  const keys = st.roots.filter((r) => r.kind === "security-key").length;
  $("groupNote").textContent = st.certified
    ? `Every device here trusts the others: connect to any of them with no code. Group ${st.group.slice(0, 8)}, ${st.roots.length} root${st.roots.length === 1 ? "" : "s"}.`
    : keys
      ? "This browser has joined, and waits for a root to sign it in: touch a security key that is one, or run `hp2p group admit` on a device that holds one."
      : "This browser has joined, and waits for a root to sign it in: run `hp2p group admit` on a device that holds one.";
  $("groupKeyBtn").hidden = st.certified || !keys;
  const ul = $("groupList");
  ul.textContent = "";
  let online = {};
  try {
    for (const d of JSON.parse(await GROUP.devices())) online[d.id] = d;
  } catch {}
  for (const m of st.members) {
    if (m.member === st.me) continue;
    const li = el("li");
    const d = online[m.device];
    const who = el("div");
    who.append(el("span", null, m.name), el("div", "muted small", `${m.browser ? "a browser" : "the hp2p app"} · ${d?.online ? "online" : d ? `offline · last seen ${ago(d.seen * 1000)}` : "offline"}`));
    const go = el("button", "small", "Connect");
    go.disabled = !st.certified || !d?.online || !!session;
    go.onclick = () => start(() => GROUP.connect(m.device, log, options.webrtc), m.name);
    li.append(who, go);
    ul.append(li);
  }
  if (!st.members.some((m) => m.member !== st.me)) ul.append(el("li", "muted small", "No other devices signed in yet."));
}
$("groupKeyBtn").onclick = async () => {
  $("pairError").hidden = true;
  try {
    setStatus("pairing", "Touch your security key");
    const prf = await touchKeyPrf();
    await GROUP.admit_self(prf);
    saveGroup();
    toast("Signed in to your group");
    log("group: signed this browser in with the security key");
  } catch (e) {
    keyError(e);
  } finally {
    setStatus("idle", "Not connected");
    renderGroup();
  }
};
$("groupLeaveBtn").onclick = () => {
  GROUP.leave();
  saveGroup();
  renderGroup();
  $("groupWrap").hidden = true;
  toast("Left the group (pairings made with a code stay)");
};

// ---------- invites ----------
// Each live invite waits here for devices to redeem it, while the page is open.

const liveInvites = new Map(); // id -> Hp2pInvite
const linkFor = (inv) => `${location.origin}${location.pathname}${location.search}#${inv.fragment()}`;
function saveInvites() {
  INVITES = [...liveInvites.values()].map((inv) => inv.to_json());
  sealedWrite(INVITE_STORE, INVITES);
}
const untilText = (t) => {
  const s = Math.max(0, t - Date.now() / 1000);
  return s > 2 * 86400 ? `${Math.round(s / 86400)} days` : s > 7200 ? `${Math.round(s / 3600)} hours` : `${Math.max(1, Math.round(s / 60))} min`;
};
function renderInvites() {
  const ul = $("inviteList");
  ul.textContent = "";
  for (const inv of liveInvites.values()) {
    const li = el("li", "invite");
    const left = inv.uses_left();
    li.append(
      el("div", "code mono", inv.code()),
      el(
        "div",
        "muted small",
        `${left < 0 ? "Any number of devices" : left === 1 ? "1 more device" : `${left} more devices`} · ends in ${untilText(inv.expires_at())} · used ${inv.used()} times`,
      ),
    );
    const qr = el("div", "qr-small");
    qr.hidden = true;
    const btns = el("div", "row");
    const show = el("button", "ghost small", "QR code");
    show.onclick = () => {
      if (!qr.firstChild) qr.innerHTML = qr_svg(linkFor(inv)); // SVG made by the library from our own link
      qr.hidden = !qr.hidden;
    };
    const cl = el("button", "ghost small", "Copy link");
    cl.onclick = () => copy(linkFor(inv), "Invite link copied");
    const cc = el("button", "ghost small", "Copy code");
    cc.onclick = () => copy(inv.code(), "Invite code copied");
    const rv = el("button", "ghost small", "Withdraw");
    rv.onclick = async () => {
      liveInvites.delete(inv.id());
      saveInvites();
      renderInvites();
      await inv.revoke().catch((e) => log(`withdrawing invite: ${e.message ?? e}`));
      toast("Invite withdrawn");
    };
    btns.append(cl, cc, show, rv);
    li.append(btns, qr);
    ul.append(li);
  }
}
async function serveInvite(inv) {
  const id = inv.id();
  liveInvites.set(id, inv);
  renderInvites();
  while (liveInvites.has(id) && inv.live()) {
    try {
      const s = await inv.next(log, options.webrtc);
      saveInvites();
      const rec = JSON.parse(s.pair_record());
      log(`a device paired with invite ${id}`);
      if (!session && !resume.on) {
        attach(s);
      } else {
        // This page carries one session at a time: keep the new pairing to reconnect later.
        savePairing(rec);
        s.close().catch(() => {});
        toast("A device paired with your invite");
        renderSaved();
      }
    } catch (e) {
      saveInvites();
      const msg = e.message ?? String(e);
      log(`invite ${id}: ${msg}`);
      if (/expired|withdrawn|ended/.test(msg)) break;
      await new Promise((r) => setTimeout(r, 1000));
    }
    renderInvites();
  }
  liveInvites.delete(id);
  saveInvites();
  renderInvites();
}
$("inviteLink").onclick = (e) => {
  e.preventDefault();
  $("invitesWrap").hidden = false;
  $("invitesWrap").scrollIntoView({ behavior: "smooth" });
};
$("inviteForm").onsubmit = async (e) => {
  e.preventDefault();
  $("inviteBtn").disabled = true;
  try {
    const inv = await create_invite(WORKER, Number($("inviteUses").value), Number($("inviteTtl").value), 6);
    serveInvite(inv);
    saveInvites();
    toast("Invite made");
  } catch (err) {
    log(`making an invite: ${err.message ?? err}`);
    toast(`Couldn't make an invite: ${err.message ?? err}`);
  } finally {
    $("inviteBtn").disabled = false;
  }
};

$("closeBtn").onclick = async () => {
  userClosed = true;
  wakeResume?.();
  const s = session;
  session = null;
  clearInterval(refresh.timer);
  await s?.close();
  location.reload();
};

// ---------- chat ----------

function chatLine(who, m) {
  $("chatEmpty")?.remove();
  const box = $("chatlog");
  box.append(el("div", who === "me" ? "msg me" : "msg", m));
  box.scrollTop = 1e9;
}
function onChat(m) {
  heard();
  chatLine("them", m);
}
$("chatForm").onsubmit = async (e) => {
  e.preventDefault();
  const m = $("chatIn").value;
  if (!m || !session) return;
  $("chatIn").value = "";
  try {
    await session.chat(m);
    chatLine("me", m);
  } catch (err) {
    log(`chat: ${err.message ?? err}`);
    toast("Message didn't send");
  }
};

// ---------- files ----------

function transferRow(t) {
  const li = el("li");
  const top = el("div", "top");
  const name = el("span", "fname", `${t.dir === "out" ? "↑" : "↓"} ${t.name}`);
  const r = el("span", "rate", "");
  top.append(name, r);
  const bar = el("div", "bar");
  const fill = el("i");
  bar.append(fill);
  li.append(top, bar);
  $("transfers").prepend(li);
  t.ui = { li, r, fill, name };
  return t;
}
function drawTransfer(t) {
  const pct = t.size ? Math.min(100, (t.done_bytes / t.size) * 100) : 100;
  t.ui.fill.style.width = `${pct}%`;
  const elapsed = t.ms ?? performance.now() - t.started;
  if (t.error) {
    t.ui.li.className = "err";
    t.ui.r.textContent = t.error;
  } else if (t.finished) {
    t.ui.li.className = "done";
    t.ui.r.textContent = `${bytes(t.size)} in ${ms(t.ms)} · ${rate(t.size, t.ms)} · ${routeName(lastReport ?? { routes: [] }, t.route)}`;
  } else if (t.paused) {
    t.ui.r.textContent = `${bytes(t.done_bytes)} of ${bytes(t.size)} · paused`;
  } else {
    t.ui.r.textContent = `${bytes(t.done_bytes)} of ${bytes(t.size)} · ${rate(t.done_bytes, elapsed)}`;
  }
}

async function sendBytes(name, data, label) {
  if (!session) return;
  const t = transferRow({ dir: "out", name: label ?? name, size: data.length, done_bytes: 0, started: performance.now() });
  transfers.push(t);
  const s = session;
  const id = `t${transfers.length}-${Date.now()}`;
  // Pause holds the file between chunks; the session stays up and the other side waits.
  const pause = el("button", "ghost small", "Pause");
  pause.onclick = () => {
    const want = !t.paused;
    if (!s.pause_transfer?.(id, want)) return;
    t.paused = want;
    if (want) t.pausedAt = performance.now();
    else t.started += performance.now() - t.pausedAt; // the rate leaves out the pause
    pause.textContent = want ? "Resume" : "Pause";
    t.ui.li.classList.toggle("paused", want);
    drawTransfer(t);
  };
  if (data.length > 1024 * 1024) t.ui.r.after(pause);
  activity();
  try {
    t.ms = await s.send_file(
      name,
      data,
      (n) => {
        t.done_bytes = n;
        drawTransfer(t);
      },
      id,
    );
    t.done_bytes = data.length;
    t.finished = true;
    t.route = session.route();
    log(`sent ${label ?? name}: ${bytes(t.size)} in ${ms(t.ms)} over ${t.route}`);
  } catch (e) {
    t.error = `failed: ${e.message ?? e}`;
    log(`send ${label ?? name}: ${e.message ?? e}`);
  }
  pause.remove();
  t.ui.li.classList.remove("paused");
  drawTransfer(t);
}

const incoming = new Map();
function onFile(f) {
  heard();
  const key = f.name;
  let t = incoming.get(key);
  if (!t) {
    t = transferRow({ dir: "in", name: f.speed_test ? "Speed test" : f.name, size: f.size, done_bytes: 0, started: performance.now() });
    transfers.push(t);
    incoming.set(key, t);
  }
  t.done_bytes = f.received;
  if (f.error) t.error = f.error;
  if (f.done) {
    incoming.delete(key);
    if (!f.error) {
      t.finished = true;
      t.ms = f.ms;
      t.route = session?.route();
      log(`received ${f.speed_test ? "speed test" : f.name}: ${bytes(f.size)} in ${ms(f.ms)}`);
      if (f.data) {
        const url = URL.createObjectURL(new Blob([f.data]));
        const a = el("a", null, f.name);
        a.href = url;
        a.download = f.name;
        t.ui.name.textContent = "↓ ";
        t.ui.name.append(a);
      }
    }
  }
  drawTransfer(t);
}

async function sendFiles(files) {
  for (const f of files) {
    if (f.size > 512 * 1024 * 1024) {
      toast(`${f.name} is over 512 MB`);
      continue;
    }
    await sendBytes(f.name, new Uint8Array(await f.arrayBuffer()));
  }
}
$("fileIn").onchange = () => {
  sendFiles([...$("fileIn").files]);
  $("fileIn").value = "";
};
const drop = $("drop");
drop.ondragover = (e) => {
  e.preventDefault();
  drop.classList.add("over");
};
drop.ondragleave = () => drop.classList.remove("over");
drop.ondrop = (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  sendFiles([...e.dataTransfer.files]);
};
document.querySelectorAll("[data-mb]").forEach((b) => {
  b.onclick = () => {
    const mb = Number(b.dataset.mb);
    // Random bytes, so nothing on the path can compress them.
    const data = new Uint8Array(mb << 20);
    for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
    sendBytes(`.hp2p-speedtest-${mb}MB`, data, `Speed test, ${mb} MB`);
  };
});

// ---------- debug report ----------

function debugReport() {
  const sorted = [...pings].sort((a, b) => a - b);
  return {
    hp2p: version(),
    made_at: new Date().toISOString(),
    page: location.origin + location.pathname, // no code, no query
    worker: WORKER,
    user_agent: navigator.userAgent,
    options,
    connected: !!session,
    state: session?.state?.() ?? null,
    role: session?.role() ?? null,
    peer: session ? session.peer().slice(0, 8) : null, // a prefix only
    route_now: session?.route() ?? null,
    route_rtt_ms: session?.route_rtt_ms() ?? null,
    ping_ms: pings.length ? { last: pings.at(-1), median: sorted[sorted.length >> 1], min: sorted[0], max: sorted.at(-1), samples: [...pings] } : null,
    transfers: transfers.map((t) => ({
      dir: t.dir,
      speed_test: t.name.startsWith("Speed test"),
      bytes: t.size,
      ms: t.ms ?? null,
      route: t.route ?? null,
      error: t.error ?? null,
    })),
    report: lastReport,
    path: lastPath, // the winning WebRTC pair, with addresses: this report is yours
    peer_addrs: peerAddrs, // the other device's direct addresses, when it's an installed app
    last_heard_ms_ago: lastHeard ? Date.now() - lastHeard : null,
    turn_check: turnCheck?.rows ?? null,
    network: { this: netThis, peer: session?.peer_network ? json(() => session.peer_network(), null) : null },
    candidates: session?.candidates ? json(() => session.candidates(), null) : null, // with addresses: this report is yours
    pairs: session?.pairs_detail ? json(() => session.pairs_detail(), null) : null,
    timeline: snapshot().timeline,
    events,
  };
}
async function copy(text, done) {
  try {
    await navigator.clipboard.writeText(text);
    toast(done);
  } catch {
    // Clipboard blocked (insecure context or permission): offer a download instead.
    const a = el("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    a.download = "hp2p-debug-report.json";
    a.click();
    toast("Saved as a file instead");
  }
}
$("copyReport").onclick = () => copy(JSON.stringify(debugReport(), null, 2), "Debug report copied");

// ---------- start ----------

await init();
wasmReady = true;
if (params.has("noreports")) set_error_reports(false);
$("version").textContent = `v${version()}`;
vaultKey = await openVault();
PAIRS = await sealedRead(STORE);
INVITES = await sealedRead(INVITE_STORE);
if (vaultKey && localStorage.getItem(STORE)) storePairings(PAIRS); // seal a plain copy from before
$("vaultNote").textContent = vaultKey
  ? "Pairings and invites are kept encrypted, under a key this browser keeps and won't hand out."
  : "This browser can't keep a private key store here, so pairings and invites are kept unencrypted in its local storage.";
if (unreadable) $("vaultNote").textContent += " Pairings saved before couldn't be decrypted (this browser's key store was cleared), so pair those devices again.";
renderSaved();
{
  const g = await sealedRead(GROUP_STORE);
  try {
    GROUP = group_from_json(WORKER, "", typeof g === "string" ? g : "");
  } catch (e) {
    log(`group: couldn't read this browser's group (${e.message ?? e}); starting without one`);
    GROUP = group_from_json(WORKER, "", "");
  }
  saveGroup();
  GROUP.sync().then(saveGroup, () => {}).finally(renderGroup);
}
for (const j of INVITES) {
  try {
    const inv = invite_from_json(j);
    if (inv.live()) serveInvite(inv);
  } catch {}
}
if (liveInvites.size) $("invitesWrap").hidden = false;
saveInvites();
setView(view, params.get("tab"));
const fromLink = decodeURIComponent(location.hash.slice(1)).trim();
if (fromLink === "invites") $("invitesWrap").hidden = false;
else if (fromLink) {
  $("codeIn").value = fromLink;
  start.how = "join from an invite link";
  start(() => join(WORKER, fromLink, log, options.webrtc));
  pageStep("this", "worker", "join · PAKE messages through the mailbox (it can't read them)", "relay");
}

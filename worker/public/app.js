// Demo page glue. All networking, pairing and encryption is the Rust library compiled to
// WebAssembly (pkg/hp2p.js); this file only wires it to the page and keeps saved pairings.
import init, { host, join, reconnect, qr_svg, report_error, set_error_reports } from "./pkg/hp2p.js";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const WORKER = params.get("worker") ?? location.origin;
const STORE = "hp2p.pairings";
let session = null;

const log = (m) => {
  const t = new Date().toLocaleTimeString();
  $("log").textContent += `${t}  ${m}\n`;
  $("log").scrollTop = 1e9;
};
// Errors the library doesn't catch itself go to the Worker's error log too (code, a short
// message and the recent log lines; no addresses, codes or keys). ?noreports=1 turns it off.
let wasmReady = false;
const reportPageError = (code, msg) => {
  if (!wasmReady || params.has("noreports")) return;
  try { report_error(WORKER, code, "page", String(msg ?? "").slice(0, 300)); } catch {}
};
addEventListener("error", (e) => reportPageError("page.error", `${e.message} at ${(e.filename ?? "").split("/").pop()}:${e.lineno}`));
addEventListener("unhandledrejection", (e) => reportPageError("page.rejection", e.reason?.message ?? e.reason));

const chatLine = (who, m) => {
  $("chatlog").textContent += `${who}: ${m}\n`;
  $("chatlog").scrollTop = 1e9;
};
const webrtc = () => !$("noWebrtc").checked;

function pairings() {
  try { return JSON.parse(localStorage.getItem(STORE) ?? "[]"); } catch { return []; }
}
function savePairing(rec, name) {
  const all = pairings().filter((p) => p.rec.peer !== rec.peer);
  all.unshift({ name, rec });
  localStorage.setItem(STORE, JSON.stringify(all.slice(0, 20)));
}
function renderSaved() {
  const all = pairings();
  $("savedCard").hidden = all.length === 0;
  const t = $("saved");
  t.innerHTML = "";
  for (const p of all) {
    const tr = t.insertRow();
    const role = p.rec.role === "host" ? "waits for it" : "dials it";
    tr.insertCell().textContent = p.name;
    tr.insertCell().innerHTML = `<span class="muted">${p.rec.peer.slice(0, 8)}, this page ${role}</span>`;
    const c = tr.insertCell();
    const go = document.createElement("button");
    go.textContent = "Reconnect";
    go.onclick = () => start(() => reconnect("", JSON.stringify(p.rec), log, webrtc()), p.name);
    const rm = document.createElement("button");
    rm.textContent = "Forget";
    rm.onclick = () => {
      localStorage.setItem(STORE, JSON.stringify(pairings().filter((x) => x.rec.peer !== p.rec.peer)));
      renderSaved();
    };
    c.append(go, " ", rm);
  }
}

async function start(connect, name) {
  $("hostBtn").disabled = $("joinBtn").disabled = true;
  try {
    log(`connecting through ${WORKER}`);
    session = await connect();
  } catch (e) {
    log(`failed: ${e.message ?? e}`);
    $("hostBtn").disabled = $("joinBtn").disabled = false;
    $("hosting").hidden = true;
    $("live").hidden = false;
    return;
  }
  const rec = JSON.parse(session.pair_record());
  savePairing(rec, name ?? `device ${rec.peer.slice(0, 8)}`);
  $("start").hidden = true;
  $("live").hidden = false;
  $("peer").textContent = `peer ${session.peer().slice(0, 8)}, pinned`;
  history.replaceState(null, "", location.pathname + location.search); // drop the used code
  session.serve((m) => chatLine("them", m));
  pingLoop(session);
  setInterval(showReport, 2000);
}

async function pingLoop(s) {
  const xs = [];
  while (session === s) {
    try {
      const ms = await s.ping();
      xs.push(ms);
      if (xs.length > 40) xs.shift();
      const sorted = [...xs].sort((a, b) => a - b);
      $("ping").textContent = `${ms.toFixed(1)} ms`;
      $("pingStats").textContent = `median ${sorted[sorted.length >> 1].toFixed(1)} ms over the last ${xs.length}`;
    } catch (e) {
      $("ping").textContent = "failed";
      log(`ping: ${e.message ?? e}`);
    }
    const route = s.route();
    const b = $("route");
    b.textContent = route;
    b.className = "badge " + (route.startsWith("relay") ? "relay" : route === "none" ? "" : "direct");
    const rtt = s.route_rtt_ms();
    $("rtt").textContent = rtt == null ? "" : `path rtt ${rtt.toFixed(1)} ms`;
    await new Promise((r) => setTimeout(r, 500));
  }
}

function showReport() {
  if (!session) return;
  const r = JSON.parse(session.report_json());
  const t = $("report");
  t.innerHTML = "<tr><th>Route</th><th>State</th><th>Why</th></tr>";
  for (const x of r.routes) {
    const tr = t.insertRow();
    tr.insertCell().textContent = x.route;
    tr.insertCell().textContent = x.state + (x.rtt_ms != null ? ` (${x.rtt_ms.toFixed(1)} ms)` : "");
    tr.insertCell().textContent = x.reason ?? "";
  }
  const tr = t.insertRow();
  tr.insertCell().textContent = "summary";
  tr.insertCell().colSpan = 2;
  tr.cells[1].textContent =
    `${r.pairing}, started on ${r.started_on}` +
    (r.first_byte_ms != null ? ` in ${Math.round(r.first_byte_ms)} ms` : "") +
    (r.upgrade_ms != null ? `, upgraded after ${Math.round(r.upgrade_ms)} ms` : "");
}

$("hostBtn").onclick = () =>
  start(() =>
    host(
      WORKER,
      (code) => {
        const link = `${location.origin}${location.pathname}${location.search}#${code}`;
        $("code").textContent = code;
        $("link").href = $("link").textContent = link;
        $("qr").innerHTML = qr_svg(link);
        $("hosting").hidden = false;
      },
      log,
      webrtc(),
    ),
  );
$("joinBtn").onclick = () => {
  const code = $("codeIn").value.trim();
  if (code) start(() => join(WORKER, code, log, webrtc()));
};
$("chatForm").onsubmit = async (e) => {
  e.preventDefault();
  const m = $("chatIn").value;
  if (!m || !session) return;
  $("chatIn").value = "";
  try {
    await session.chat(m);
    chatLine("you", m);
  } catch (err) {
    log(`chat: ${err.message ?? err}`);
  }
};
$("closeBtn").onclick = async () => {
  const s = session;
  session = null;
  await s?.close();
  location.reload();
};

await init();
wasmReady = true;
if (params.has("noreports")) set_error_reports(false);
renderSaved();
const fromLink = decodeURIComponent(location.hash.slice(1));
if (fromLink) {
  $("codeIn").value = fromLink;
  start(() => join(WORKER, fromLink, log, webrtc()));
}

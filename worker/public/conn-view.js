// The connection views: Summary, Sequence and Traffic, drawn from one snapshot of a
// session. No imports and no build step, so any page that embeds HP2P (this demo, a remote
// browser) can load it with conn-view.css beside it:
//
//   import { createConnView } from "./conn-view.js";
//   const view = createConnView(document.querySelector("#conn"), { onRetry, onCheckNetwork, onCheckTurn, onCopyReport, logEl });
//   view.update(snapshot);   // as often as you like; only what changed is redrawn
//
// A snapshot (every field optional):
//   state      "relay" | "upgrading" | "direct" | "turn" | "relay-only" | "closed" | "idle"
//   route      the library's route(): "relay-websocket", "webrtc", "iroh-direct-udp", ...
//   rtt_ms     the route's round trip
//   report     JSON.parse(session.report_json())
//   path       JSON.parse(session.path_detail())        the WebRTC pair in use
//   timeline   [{at, from, to, label, kind}]             session.timeline() plus the page's own
//   net        {this, peer}                             session.network() / peer_network()
//   candidates JSON.parse(session.candidates())         {local: [...], remote: [...]}
//   pairs      JSON.parse(session.pairs_detail())
//   peerAddrs  JSON.parse(await session.peer_addrs())    an installed peer's direct addresses
//   turn       {at, rows: [...]}                         from netcheck.checkTurn
//   devices    {this, peer}                             "Chrome 131 on macOS"
//   worker     the Worker's origin
//   rate       {text}                                   last measured throughput
//   ping_ms    {last, median}

const LANES = [
  { id: "this", name: "This device" },
  { id: "worker", name: "Your Worker", sub: "mailbox · relay · /ice" },
  { id: "stun", name: "STUN" },
  { id: "turn", name: "TURN" },
  { id: "peer", name: "Other device" },
];
const LANE_INDEX = Object.fromEntries(LANES.map((l, i) => [l.id, i]));

const LADDER = [
  { stage: "Connect now, through the relay" },
  { id: "relay-websocket", name: "Relay over WebSocket", what: "Both devices connect out to your Worker on port 443, which forwards encrypted packets it can't read. Comes up first and works on almost any network." },
  { id: "relay-polling", name: "Relay over HTTPS polling", what: "The same relay over ordinary HTTPS requests, used only when a proxy or firewall breaks WebSockets." },
  { stage: "Then climb to a direct path" },
  { id: "stun", name: "Find the public address (STUN)", what: "Asks a STUN server which address and port the internet sees, so the two devices can try to reach each other through their routers." },
  { id: "webrtc-direct", name: "Direct WebRTC", what: "Data goes straight between the devices over a WebRTC data channel. Fastest, and nothing to relay." },
  { id: "webrtc-turn", name: "WebRTC through TURN", what: "When routers block a direct path, a TURN server relays the WebRTC traffic. Slower than direct, still end to end encrypted." },
  { id: "iroh-direct-udp", name: "Direct UDP (apps only)", what: "Two installed apps punch straight through with raw UDP. Browsers can't send raw UDP, so a page skips this." },
];
const STATE_LABEL = { idle: "not tried yet", pending: "trying", ok: "works", selected: "in use", blocked: "blocked", failed: "failed", skipped: "skipped", unknown: "can't tell" };
const NAT_TEXT = {
  open: "no NAT (a public address)",
  "endpoint-independent": "keeps one public port (hole punching friendly)",
  symmetric: "symmetric: a new public port per destination",
  "udp-blocked": "UDP blocked",
  unknown: "not checked yet",
};
const NAT_SHORT = { open: "no NAT", "endpoint-independent": "port-keeping NAT", symmetric: "symmetric NAT", "udp-blocked": "UDP blocked", unknown: "NAT unknown" };
const CAND_NAME = { host: "local", "host-mdns": "local (.local name)", srflx: "public (STUN)", prflx: "public (seen by peer)", relay: "TURN relay" };

// ---------- small helpers ----------

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "data") for (const [dk, dv] of Object.entries(v)) e.dataset[dk] = dv;
    else if (k.startsWith("on")) e[k] = v;
    // Through the CSSOM: the page's CSP (style-src 'self') blocks style attributes.
    else if (k === "style") for (const d of String(v).split(";")) {
      const i = d.indexOf(":");
      if (i > 0) e.style.setProperty(d.slice(0, i).trim(), d.slice(i + 1).trim());
    }
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) e.append(kid instanceof Node ? kid : String(kid));
  return e;
}
const ms = (x) => (x == null ? "–" : x < 1000 ? `${Math.round(x)} ms` : `${(x / 1000).toFixed(x < 10000 ? 2 : 1)} s`);
const mono = (t) => h("span", { class: "cv-mono" }, t ?? "–");

export function inUse(report, route) {
  if (route === "webrtc") {
    const r = Object.fromEntries((report?.routes ?? []).map((x) => [x.route, x]));
    if (r["webrtc-direct"]?.state === "ok") return ["webrtc-direct"];
    if (r["webrtc-turn"]?.state === "ok" && r["webrtc-direct"]?.state === "blocked") return ["webrtc-turn"];
    return ["webrtc-direct", "webrtc-turn"].filter((id) => r[id] && r[id].state !== "failed");
  }
  return [route];
}

// Which kind of path carries the session: "relay", "direct", "turn" or "none".
function pathKind(s) {
  if (s.state === "turn") return "turn";
  if (s.state === "direct") return "direct";
  const r = s.route ?? "none";
  if (r.startsWith("relay")) return "relay";
  if (r === "webrtc") return s.path?.local?.type === "relay" || s.path?.remote?.type === "relay" ? "turn" : "direct";
  if (r === "none") return "none";
  return "direct";
}

export function routeName(s) {
  const k = pathKind(s);
  if (k === "turn") return "WebRTC via TURN";
  if (k === "relay") return s.route === "relay-polling" ? "Relay (HTTPS polling)" : "Relay (WebSocket)";
  if (s.route === "iroh-direct-udp") return "Direct UDP";
  if (k === "direct") return "Direct WebRTC";
  return "–";
}

function endText(c) {
  if (!c) return "?";
  const via = c.type === "relay" && c.relay_protocol ? ` via ${c.relay_protocol}` : "";
  return `${CAND_NAME[c.type] ?? c.type ?? "?"} ${c.protocol ?? ""} ${c.address ?? "?"}:${c.port ?? "?"}${via}`.replace(/\s+/g, " ");
}
const addr = (c) => (c?.address ? `${c.address}:${c.port}` : null);
// Both ends of the pair in use are local addresses: the devices share a network.
const sameLan = (s) => s.path?.local?.type === "host" && s.path?.remote?.type === "host";

// ---------- diagnosis: why the session isn't direct, most likely first ----------

// Each finding: {level: "likely" | "possible" | "ruled-out" | "ok", title, detail, side}.
// The order of the rules is the order of how often each cause is behind a failed direct path.
export function diagnose(s) {
  const out = [];
  const me = s.net?.this;
  const peer = s.net?.peer;
  const rep = s.report ?? {};
  const kind = pathKind(s);
  const verdict = rep.direct_verdict ?? "";
  const notes = rep.direct_notes ?? [];
  const direct = (s.pairs ?? []).filter((p) => !String(p.local).startsWith("relay") && !String(p.remote).startsWith("relay"));
  const sum = (k) => direct.reduce((a, p) => a + (p[k] ?? 0), 0);
  const evidence = direct.length ? `${sum("sent")} direct checks sent, ${sum("answered")} answered; ${sum("received")} of theirs reached us.` : "";

  if (kind === "direct") {
    out.push({ level: "ok", title: "A direct path carries the session", detail: "Nothing to fix: the two devices reach each other without a relay." });
    return out;
  }
  if (rep.webrtc_attempts === 0 && !direct.length && kind === "relay" && s.state !== "relay-only") {
    out.push({ level: "possible", title: "Direct hasn't been tried yet", detail: "The session starts on the relay and tries direct paths in the background." });
  }
  if (me?.nat === "udp-blocked" || rep.routes?.some((r) => r.route === "stun" && r.state === "blocked")) {
    out.push({ level: "likely", side: "this", title: "This network blocks UDP", detail: "No STUN server answered over UDP, so no direct path can be made from here. TURN over TCP or TLS on 443, or the relay, carries it." });
  }
  if (me?.nat === "symmetric") {
    const p = me.ports?.length > 1 ? ` (ports ${me.ports.join(" and ")})` : "";
    out.push({ level: "likely", side: "this", title: "This network's NAT is symmetric", detail: `It gives each server a different public port${p}, so the other device aims at a port that is already gone.${evidence ? ` ${evidence}` : ""}` });
  }
  if (peer?.nat === "symmetric") {
    const p = peer.ports?.length > 1 ? ` (ports ${peer.ports.join(" and ")})` : "";
    out.push({ level: "likely", side: "peer", title: "The other device's NAT is symmetric", detail: `Its router gives each destination its own public port${p}, so our checks go to the wrong port.` });
  }
  if (peer?.nat === "udp-blocked") out.push({ level: "likely", side: "peer", title: "The other device's network blocks UDP", detail: "It reached no STUN server over UDP." });
  for (const n of notes) {
    if (/mDNS/i.test(n)) out.push({ level: "likely", title: "Couldn't resolve the other device's .local name", detail: `${n}. Common when both are on one network that blocks multicast; the public path should still work.` });
    else if (/hairpin/i.test(n)) out.push({ level: "likely", title: "Both devices share one public address, and the router doesn't loop back", detail: n });
  }
  if (me?.cgnat) out.push({ level: "possible", side: "this", title: "This device is behind carrier-grade NAT", detail: "Its own address is in 100.64.0.0/10: two NATs sit in the way, and hole punching through two is unreliable." });
  if (peer?.cgnat) out.push({ level: "possible", side: "peer", title: "The other device is behind carrier-grade NAT", detail: "Its own address is in 100.64.0.0/10: its ISP adds a second NAT before the home router." });
  if (/their checks reach us, but ours never reach them/.test(verdict)) {
    out.push({ level: "likely", side: "peer", title: "The other side's firewall drops our checks", detail: `Its checks get out to us, but nothing we send gets in. ${evidence}` });
  } else if (/our checks reach them, but theirs never reach us/.test(verdict)) {
    out.push({ level: "likely", side: "this", title: "This network's firewall drops their checks", detail: `Ours get to them, but theirs never arrive here. ${evidence}` });
  } else if (/blocked both ways/.test(verdict) && !out.some((f) => f.level === "likely")) {
    out.push({ level: "likely", title: "Direct checks are lost both ways", detail: `${evidence} Usually a symmetric NAT or a strict firewall on one side; run the network check to find which.` });
  } else if (/TURN was chosen/.test(verdict)) {
    out.push({ level: "possible", title: "A direct pair works, but TURN was chosen", detail: "ICE picked the TURN pair first; a direct retry should move the session over." });
  }
  if (s.turn?.rows?.length && !s.turn.rows.some((r) => r.ok)) {
    out.push({ level: "likely", title: "No TURN transport gets out from here", detail: "Every TURN URL failed, so only the relay through your Worker can carry the session." });
  }

  // What's been ruled out, so nobody chases it.
  const ruled = [];
  if (me?.udp) ruled.push("UDP is blocked here (STUN answered)");
  if (me?.nat === "endpoint-independent") ruled.push("a symmetric NAT here (one public port for every server)");
  if (peer?.nat === "endpoint-independent") ruled.push("a symmetric NAT on the other side");
  if (rep.ice?.remote?.some((k) => k.startsWith("host/"))) ruled.push("an unresolved .local name (the other side offered a plain address)");
  if (!notes.some((n) => /share one public address/.test(n)) && s.candidates?.local?.length) ruled.push("NAT hairpin (the devices are on different public addresses)");
  if (ruled.length) out.push({ level: "ruled-out", title: "Ruled out", detail: ruled.join(" · ") });
  if (!me) out.push({ level: "possible", title: "This network hasn't been checked yet", detail: "Run the network check to find this network's NAT kind." });
  return out;
}

// One line on what would most likely get a direct path.
export function suggestFix(findings) {
  const t = findings.filter((f) => f.level === "likely").map((f) => f.title).join(" ");
  if (/blocks UDP/.test(t)) return "Try another network (a phone hotspot), or allow outbound UDP. Until then TURN over TLS 443 or the relay carries the session.";
  if (/symmetric/.test(t)) return "Join from a phone hotspot or a home network, or forward a UDP port (or turn on UPnP) on the other device's router.";
  if (/\.local/.test(t)) return "Turn off the browser's hide-local-IP setting, or allow multicast DNS on this network.";
  if (/loop back/.test(t)) return "Use the router's NAT loopback (hairpin) setting, or put one device on another network.";
  if (/firewall/.test(t)) return "Allow inbound UDP replies on the side named above, or use TURN (it already carries the session).";
  return "";
}

// ---------- the view ----------

export function createConnView(root, opts = {}) {
  const tabs = [
    ["summary", "Summary"],
    ["sequence", "Sequence"],
    ["traffic", "Traffic"],
    ...(opts.logEl ? [["log", "Log"]] : []),
  ];
  const tablist = h("div", { class: "cv-tabs", role: "tablist", "aria-label": "Connection views" });
  const panels = {};
  const buttons = {};
  for (const [id, name] of tabs) {
    const b = h("button", { class: "cv-tab", role: "tab", id: `cv-tab-${id}`, "aria-controls": `cv-panel-${id}`, "aria-selected": "false", type: "button" }, name);
    b.onclick = () => show(id, true);
    buttons[id] = b;
    tablist.append(b);
    panels[id] = h("div", { class: "cv-panel", role: "tabpanel", id: `cv-panel-${id}`, "aria-labelledby": `cv-tab-${id}`, hidden: true });
  }
  if (opts.logEl) panels.log.append(opts.logEl);
  root.classList.add("cv");
  root.append(tablist, ...Object.values(panels));
  let current = null;
  let last = {};
  let snap = {};

  function show(id, user) {
    if (!panels[id]) id = "summary";
    current = id;
    for (const [k, b] of Object.entries(buttons)) {
      b.setAttribute("aria-selected", String(k === id));
      b.tabIndex = k === id ? 0 : -1;
      panels[k].hidden = k !== id;
    }
    last = {};
    draw();
    if (user) opts.onTab?.(id);
  }
  tablist.onkeydown = (e) => {
    const ids = tabs.map((t) => t[0]);
    const i = ids.indexOf(current);
    const next = e.key === "ArrowRight" ? ids[(i + 1) % ids.length] : e.key === "ArrowLeft" ? ids[(i - 1 + ids.length) % ids.length] : null;
    if (next) {
      e.preventDefault();
      show(next, true);
      buttons[next].focus();
    }
  };

  // Redraw a section only when its own inputs changed.
  function section(key, parent, inputs, build) {
    const k = JSON.stringify(inputs);
    if (last[key]?.k === k && last[key].el.isConnected) return;
    const fresh = build();
    fresh.dataset.cvKey = key;
    const old = [...parent.children].find((c) => c.dataset.cvKey === key);
    if (old) old.replaceWith(fresh);
    else parent.append(fresh);
    last[key] = { k, el: fresh };
  }

  function draw() {
    const s = snap;
    if (current === "summary") drawSummary(s);
    if (current === "sequence") drawSequence(s);
    if (current === "traffic") drawTraffic(s);
  }

  // ---------- Summary ----------
  function drawSummary(s) {
    const p = panels.summary;
    if (!p.firstChild) {
      for (const k of ["head", "tiles", "path", "why", "ladder", "turn", "net", "cands", "pairs"]) p.append(h("div", { class: `cv-slot cv-slot-${k}` }));
    }
    const slot = (k) => p.querySelector(`.cv-slot-${k}`);
    const kind = pathKind(s);
    section("head", slot("head"), [s.state, s.route, kind, s.devices, s.report?.key_exchange], () => {
      const title =
        !s.report ? "Not connected yet"
        : kind === "direct" ? "Connected directly, end to end encrypted"
        : kind === "turn" ? "Connected through TURN, end to end encrypted"
        : kind === "relay" ? "Connected through your Worker's relay, end to end encrypted"
        : "Connecting";
      const sub =
        !s.report ? "Pair a device to see how the connection is made. You can check this network now."
        : kind === "turn" ? "No direct path got through, so a TURN server relays the traffic. It can't read it."
        : kind === "relay" ? (s.state === "upgrading" ? "Trying for a direct path in the background." : "The relay carries the session while direct paths are tried. It can't read it.")
        : kind === "direct" ? "Nothing in the middle: the fastest path there is."
        : "";
      const actions = h("div", { class: "cv-actions" });
      if (opts.onCheckNetwork) actions.append(h("button", { type: "button", class: "ghost small", onclick: () => opts.onCheckNetwork() }, "Check this network"));
      if (opts.onRetry && s.report && kind !== "direct") actions.append(h("button", { type: "button", class: "ghost small", onclick: () => opts.onRetry() }, "Try direct again"));
      if (opts.onCopyReport) actions.append(h("button", { type: "button", class: "ghost small", onclick: () => opts.onCopyReport() }, "Copy debug report"));
      return h("div", { class: "cv-head" },
        s.devices?.peer ? h("div", { class: "cv-kicker" }, `With ${s.devices.peer}`) : null,
        h("h2", { class: "cv-title" }, title),
        sub ? h("p", { class: "cv-sub" }, sub) : null,
        actions);
    });
    section("tiles", slot("tiles"), s.report ? [routeName(s), Math.round(s.rtt_ms ?? -1), s.ping_ms, s.rate, s.report.first_byte_ms, s.report.upgrade_ms, s.report.key_exchange, s.path?.local?.url] : null, () => {
      if (!s.report) return h("div");
      const rep = s.report;
      const tile = (label, value, hint, cls) => h("div", { class: `cv-tile ${cls ?? ""}` }, h("div", { class: "cv-label" }, label), h("div", { class: "cv-value" }, value), h("div", { class: "cv-hint" }, hint ?? " "));
      const turnUrl = s.path?.local?.url ?? s.path?.remote?.url;
      return h("div", { class: "cv-tiles" },
        tile("Route", routeName(s), turnUrl ? turnUrl.replace(/\?.*$/, "").replace(/^turns?:/, "") : s.route ?? "", `k-${kind}`),
        tile("Round trip", s.rtt_ms != null ? `${s.rtt_ms.toFixed(1)} ms` : "–", s.ping_ms?.median != null ? `ping median ${s.ping_ms.median} ms` : null),
        tile("Throughput", s.rate?.text ?? "–", s.rate?.hint ?? "send a file to measure"),
        tile("Connected in", ms(rep.first_byte_ms), rep.upgrade_ms != null ? `off the relay at ${ms(rep.upgrade_ms)}` : "over the relay"),
        tile("Encryption", "End to end", rep.key_exchange ? `TLS 1.3 · ${rep.key_exchange}` : "TLS 1.3", "k-e2e"));
    });
    section("path", slot("path"), s.report ? [hops(s), kind] : null, () => (s.report ? h("div", { class: "cv-card" }, h("h3", null, "The path right now"), hopChain(s, true)) : h("div")));
    const findings = s.report || s.net?.this ? diagnose(s) : [];
    section("why", slot("why"), [findings, kind], () => {
      if (!findings.length) return h("div");
      const fix = suggestFix(findings);
      return h("div", { class: "cv-card" },
        h("h3", null, kind === "direct" ? "Direct path" : "Why not direct"),
        h("ul", { class: "cv-findings" }, findings.map((f) =>
          h("li", { data: { level: f.level } },
            h("div", null, h("span", { class: "cv-level" }, f.level === "ruled-out" ? "Ruled out" : f.level === "ok" ? "OK" : f.level === "likely" ? "Likely" : "Possible"), " ", f.level === "ruled-out" ? null : h("b", null, f.title)),
            h("div", { class: "cv-detail" }, f.detail)))),
        fix ? h("p", { class: "cv-fix" }, h("b", null, "What would fix it: "), fix) : null);
    });
    section("ladder", slot("ladder"), s.report ? [s.report.routes, s.route, Math.round(s.rtt_ms ?? 0), s.report.history?.length] : null, () => (s.report ? ladder(s) : h("div")));
    section("turn", slot("turn"), [s.turn, !!opts.onCheckTurn, !!s.report], () => turnTable(s));
    section("net", slot("net"), [s.net, s.worker, s.devices, s.peerAddrs, s.path?.local?.network], () => netFacts(s));
    section("cands", slot("cands"), s.candidates ?? null, () => candTable(s));
    section("pairs", slot("pairs"), [s.pairs, s.report?.direct_verdict], () => pairTable(s));
  }

  function ladder(s) {
    const using = new Set(s.route && s.route !== "none" ? inUse(s.report, s.route) : []);
    const by = Object.fromEntries((s.report.routes ?? []).map((x) => [x.route, x]));
    const ol = h("ol", { class: "cv-ladder" });
    const known = new Set(LADDER.filter((r) => r.id).map((r) => r.id));
    const rows = [...LADDER, ...(s.report.routes ?? []).filter((x) => !known.has(x.route) && x.route !== "webrtc").map((x) => ({ id: x.route, name: x.route }))];
    for (const r of rows) {
      if (r.stage) {
        ol.append(h("li", { class: "cv-stage" }, r.stage));
        continue;
      }
      const x = by[r.id];
      const st = using.has(r.id) ? "selected" : x?.state ?? "idle";
      const bits = [];
      if (x?.at_ms != null) bits.push(`at ${ms(x.at_ms)}`);
      const rtt = st === "selected" && s.rtt_ms != null ? s.rtt_ms : x?.rtt_ms;
      if (rtt != null) bits.push(`rtt ${rtt.toFixed(1)} ms`);
      const why = x?.reason;
      ol.append(h("li", { class: "cv-rung", data: { s: st } },
        h("span", { class: "cv-ico" }),
        h("div", null, h("span", { class: "cv-name" }, r.name), r.what ? h("div", { class: "cv-what" }, r.what) : null, why ? h("div", { class: "cv-why" }, st === "ok" || st === "selected" ? why : `Why: ${why}`) : null),
        h("div", { class: "cv-meta" }, h("span", { class: "cv-mono" }, bits.join(" · ")), h("span", { class: "cv-state" }, STATE_LABEL[st] ?? st))));
    }
    const hist = (s.report.history ?? []).slice(-8).map((x) => `${x.state} ${ms(x.at_ms)}`).join(" → ");
    return h("div", { class: "cv-card" }, h("h3", null, "Routes tried"), ol, hist ? h("p", { class: "cv-small cv-muted" }, `States: ${hist}`) : null);
  }

  function turnTable(s) {
    const rows = s.turn?.rows ?? [];
    const card = h("div", { class: "cv-card" });
    const head = h("div", { class: "cv-row" }, h("h3", null, "TURN servers"));
    if (opts.onCheckTurn) {
      head.append(h("button", { type: "button", class: "ghost small", disabled: !s.report || s.turn?.running, onclick: () => opts.onCheckTurn() }, s.turn?.running ? "Testing…" : rows.length ? "Test again" : "Test each transport"));
    }
    card.append(head);
    const inUseUrl = s.path?.local?.type === "relay" ? s.path.local.url : null;
    if (!rows.length) {
      const turnFrom = s.report?.ice?.turn;
      card.append(h("p", { class: "cv-small cv-muted" },
        s.report
          ? `Your Worker hands out ${turnFrom && turnFrom !== "none" ? `${turnFrom} TURN credentials` : "no TURN credentials"}. Test each one to see which transports and ports this network lets out (UDP, TCP and TLS).`
          : "Needs a connection first: the TURN credentials come through the session."));
      return card;
    }
    const t = h("table", { class: "cv-table" },
      h("thead", null, h("tr", null, ["URL", "Transport", "Result", "Time", "Relay address, or the likely reason"].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", null, rows.map((r) => {
        const live = inUseUrl && r.url === inUseUrl;
        const result = r.reason === "testing" ? "testing" : live ? "in use" : r.ok ? "works" : "failed";
        return h("tr", { data: { s: r.reason === "testing" ? "pending" : live ? "selected" : r.ok ? "ok" : "failed" } },
          h("td", null, mono(r.url.replace(/[?&]transport=\w+/, ""))),
          h("td", null, r.transport.toUpperCase(), " ", r.port),
          h("td", { class: "cv-result" }, result),
          h("td", null, r.ms != null ? ms(r.ms) : "–"),
          h("td", null, r.ok ? [mono(r.relay), r.mapped ? h("span", { class: "cv-muted" }, ` · saw you as ${r.mapped}`) : null] : r.reason));
      })));
    card.append(h("div", { class: "cv-scroll" }, t));
    if (s.turn.at) card.append(h("p", { class: "cv-small cv-muted" }, `Tested ${new Date(s.turn.at).toLocaleTimeString()} from this network. Credentials come from your Worker.`));
    return card;
  }

  function netBox(title, n, extra) {
    const rows = [];
    if (n) {
      rows.push(["NAT", NAT_TEXT[n.nat] ?? n.nat]);
      if (n.public) rows.push(["Public address", mono(n.public)]);
      if (n.ports?.length > 1) rows.push(["Ports seen", mono(n.ports.join(", "))]);
      if (n.local) rows.push(["Own address", mono(n.local)]);
      rows.push(["UDP", n.udp === true ? "gets out" : n.udp === false ? "blocked" : "–"]);
      if (n.cgnat) rows.push(["ISP", "carrier-grade NAT (100.64.0.0/10)"]);
      for (const note of n.notes ?? []) rows.push(["Note", note]);
    } else {
      rows.push(["NAT", "not checked yet"]);
    }
    for (const r of extra ?? []) rows.push(r);
    return h("div", { class: "cv-tile cv-netbox" }, h("div", { class: "cv-label" }, title), h("table", { class: "cv-kv" }, h("tbody", null, rows.map(([k, v]) => h("tr", null, h("th", { scope: "row" }, k), h("td", null, v))))));
  }

  function netFacts(s) {
    const peerExtra = [];
    if (s.peerAddrs?.length) peerExtra.push(["Direct addresses", mono(s.peerAddrs.join(", "))]);
    if (!s.net?.peer && s.report) peerExtra.push(["", h("span", { class: "cv-muted" }, "Its app or page hasn't shared its network (an older version, or it hasn't checked yet).")]);
    const worker = s.worker ? [["Address", mono(s.worker.replace(/^https?:\/\//, ""))]] : [];
    if (s.report) worker.push(["Started on", s.report.started_on], ["ICE servers", s.report.ice ? `TURN: ${s.report.ice.turn}` : "not asked yet"]);
    const thisExtra = s.path?.local?.network ? [["Interface", s.path.local.network]] : [];
    return h("div", { class: "cv-card" }, h("h3", null, "Networks"),
      h("div", { class: "cv-tiles cv-tiles-3" },
        netBox(`This device${s.devices?.this ? ` · ${s.devices.this}` : ""}`, s.net?.this, thisExtra),
        netBox(`Other device${s.devices?.peer ? ` · ${s.devices.peer}` : ""}`, s.net?.peer, peerExtra),
        h("div", { class: "cv-tile cv-netbox" }, h("div", { class: "cv-label" }, "Your Worker"), h("table", { class: "cv-kv" }, h("tbody", null, worker.map(([k, v]) => h("tr", null, h("th", { scope: "row" }, k), h("td", null, v))))))));
  }

  function candTable(s) {
    const c = s.candidates;
    if (!c || (!c.local?.length && !c.remote?.length)) return h("div");
    const rows = [...(c.local ?? []).map((x) => ["This device", x]), ...(c.remote ?? []).map((x) => ["Other device", x])];
    return h("div", { class: "cv-card" }, h("h3", null, "Addresses each side offered"),
      h("div", { class: "cv-scroll" }, h("table", { class: "cv-table" },
        h("thead", null, h("tr", null, ["Side", "Kind", "Protocol", "Address : port", "Where it came from"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", null, rows.map(([side, x]) => h("tr", null,
          h("th", { scope: "row" }, side),
          h("td", null, CAND_NAME[x.type] ?? x.type),
          h("td", null, x.protocol),
          h("td", null, mono(`${x.address}:${x.port}`)),
          h("td", null, x.type === "relay" ? `TURN allocation${x.related ? `; TURN saw ${x.related}` : ""}` : x.type === "srflx" ? `STUN${x.related ? `, for ${x.related}` : ""}` : x.type === "host-mdns" ? "hidden behind a .local name" : x.type === "host" ? "a local interface" : "")))))),
      h("p", { class: "cv-small cv-muted" }, "From the latest WebRTC attempt. Only on this page; never sent to the Worker."));
  }

  function pairTable(s) {
    const pairs = s.pairs ?? [];
    if (!pairs.length) return h("div");
    const reason = (p) => {
      if (p.state === "succeeded") return p.nominated ? `works${p.rtt_ms != null ? ` · rtt ${p.rtt_ms.toFixed(0)} ms` : ""}` : "works, standing by";
      const lr = String(p.local).split("/")[0], rr = String(p.remote).split("/")[0];
      if (lr.startsWith("host") && rr.startsWith("host")) return "expected unless both are on one network";
      if (p.sent > 0 && p.answered === 0 && p.received === 0) return s.net?.this?.nat === "symmetric" ? "lost both ways: our NAT changes the port" : s.net?.peer?.nat === "symmetric" ? "lost both ways: their NAT changes the port" : "lost both ways: NAT or firewall";
      if (p.received > 0 && p.answered === 0) return "theirs reach us, ours don't reach them";
      if (p.answered > 0 && p.received === 0) return "ours reach them, theirs don't reach us";
      if (p.state === "waiting" || p.state === "frozen") return "not checked";
      return "";
    };
    return h("div", { class: "cv-card" },
      h("h3", null, "Candidate pairs checked"),
      s.report?.direct_verdict ? h("p", { class: "cv-small" }, h("b", null, "Direct: "), s.report.direct_verdict) : null,
      h("div", { class: "cv-scroll" }, h("table", { class: "cv-table" },
        h("thead", null, h("tr", null, [["This device"], ["Other device"], ["State"], ["Sent → answered", "Our checks, and the answers we got"], ["Received → replied", "Their checks that reached us, and our answers"], ["Likely reason"]].map(([x, title]) => h("th", { scope: "col", title }, x)))),
        h("tbody", null, pairs.map((p) => h("tr", { data: { s: p.state === "succeeded" ? (p.nominated ? "selected" : "ok") : p.state === "failed" ? "failed" : "idle" } },
          h("td", null, mono(`${p.local}${p.local_addr && !p.local_addr.startsWith(":") ? ` ${p.local_addr}` : ""}`)),
          h("td", null, mono(`${p.remote}${p.remote_addr && !p.remote_addr.startsWith(":") ? ` ${p.remote_addr}` : ""}`)),
          h("td", { class: "cv-result" }, `${p.state}${p.nominated ? " · nominated" : ""}`),
          h("td", null, `${p.sent} → ${p.answered}`),
          h("td", null, `${p.received} → ${p.replied}`),
          h("td", null, reason(p))))))));
  }

  // ---------- the hops, shared by Summary and Traffic ----------

  function hops(s) {
    const kind = pathKind(s);
    const me = s.net?.this, peer = s.net?.peer;
    const L = s.path?.local, R = s.path?.remote;
    const list = [];
    const myLocal = L && (L.type === "host" ? addr(L) : L.type === "relay" ? null : null);
    list.push({ k: "device", name: "This device", sub: s.devices?.this ?? "", addr: myLocal ?? me?.local ?? null });
    const myPublic = L?.type === "srflx" || L?.type === "prflx" ? addr(L) : me?.public ?? null;
    if (kind === "direct" && sameLan(s)) {
      list.push({ k: "internet", name: "The local network", sub: "same network: no NAT, nothing in the middle", addr: null });
      list.push({ k: "device", name: "Other device", sub: s.devices?.peer ?? "", addr: addr(R) });
      return list;
    }
    if (me?.nat !== "open") list.push({ k: "nat", name: "This network's NAT", sub: NAT_SHORT[me?.nat ?? "unknown"], addr: myPublic, warn: me?.nat === "symmetric" || me?.nat === "udp-blocked" || me?.cgnat });
    if (kind === "turn") {
      const relayEnd = L?.type === "relay" ? L : R?.type === "relay" ? R : null;
      const url = relayEnd?.url?.replace(/\?.*$/, "");
      const proto = relayEnd?.relay_protocol ?? s.report?.turn_transport;
      list.push({ k: "turn", name: "TURN server", sub: `relays ciphertext${proto ? ` · ${proto}` : ""}${url ? ` · ${url.replace(/^turns?:/, "")}` : ""}`, addr: addr(relayEnd) });
    } else if (kind === "relay") {
      list.push({ k: "worker", name: "Your Worker", sub: "relays ciphertext · WSS 443", addr: s.worker?.replace(/^https?:\/\//, "") ?? null });
    } else {
      list.push({ k: "internet", name: "The internet", sub: "nothing in the middle", addr: null });
    }
    const peerPublic = R?.type === "srflx" || R?.type === "prflx" ? addr(R) : peer?.public ?? null;
    if (peer?.nat !== "open") list.push({ k: "nat", name: "Other network's NAT", sub: NAT_SHORT[peer?.nat ?? "unknown"], addr: peerPublic, warn: peer?.nat === "symmetric" || peer?.nat === "udp-blocked" || peer?.cgnat });
    list.push({ k: "device", name: "Other device", sub: s.devices?.peer ?? "", addr: R?.type === "host" ? addr(R) : peer?.local ?? s.peerAddrs?.[0] ?? null });
    return list;
  }

  function hopChain(s, compact) {
    const kind = pathKind(s);
    const chain = h("div", { class: `cv-hops k-${kind}` });
    hops(s).forEach((x, i) => {
      if (i) chain.append(h("span", { class: "cv-arrow", "aria-hidden": "true" }, "→"));
      chain.append(h("div", { class: `cv-hop h-${x.k}${x.warn ? " warn" : ""}` }, h("b", null, x.name), x.sub ? h("span", { class: "cv-hop-sub" }, x.sub) : null, x.addr ? mono(x.addr) : null));
    });
    const notes = h("div", { class: "cv-pathnotes" }, h("span", { class: "cv-e2e" }, "Encrypted end to end: only the two devices hold the keys"));
    if (kind !== "relay" && s.report) notes.append(h("span", null, "Standby: the relay through your Worker, WSS 443"));
    if (kind === "turn" && s.report?.direct_probes != null) notes.append(h("span", null, `Direct retried ${s.report.direct_probes} time${s.report.direct_probes === 1 ? "" : "s"} while TURN carries it`));
    if (compact) return h("div", null, chain, notes);
    return h("div", null, chain, notes);
  }

  // ---------- Sequence ----------
  function drawSequence(s) {
    const p = panels.sequence;
    const steps = (s.timeline ?? []).slice().sort((a, b) => a.at - b.at);
    section("seq", p, [steps.length, steps.at(-1)?.at, steps.at(-1)?.label], () => {
      if (!steps.length) return h("div", { class: "cv-card" }, h("p", { class: "cv-muted" }, "Nothing yet. Pair a device and each step of the connection shows here: pairing, the relay, STUN, TURN, the offer and answer, the checks each way, and each path change."));
      const t0 = steps[0].at;
      const grid = h("div", { class: "cv-seq", role: "list", "aria-label": "Connection sequence" });
      // Lane headers, then a lifeline per lane spanning every row.
      LANES.forEach((l, i) => grid.append(h("div", { class: "cv-lane-head", style: `grid-column: ${2 + 2 * i} / ${4 + 2 * i}`, "aria-hidden": "true" }, h("b", null, l.name), l.sub ? h("span", null, l.sub) : null)));
      let row = 2;
      let prev = t0;
      const rows = [];
      for (const st of steps) {
        if (st.at - prev > 3000) rows.push({ gap: st.at - prev });
        rows.push(st);
        prev = st.at;
      }
      for (const r of rows) {
        if (r.gap) {
          grid.append(h("div", { class: "cv-gap", style: `grid-row: ${row}; grid-column: 1 / -1` }, `… ${ms(r.gap)} later`));
          row++;
          continue;
        }
        const a = LANE_INDEX[r.from] ?? 0, b = LANE_INDEX[r.to] ?? 0;
        grid.append(h("div", { class: "cv-t", style: `grid-row: ${row}` }, `+${ms(r.at - t0)}`));
        const text = r.label;
        if (a === b) {
          grid.append(h("div", { class: `cv-note k-${r.kind}`, role: "listitem", style: `grid-row: ${row}; grid-column: ${Math.max(2, 1 + 2 * a)} / ${Math.min(12, 5 + 2 * a)}` }, h("span", null, text)));
        } else {
          const lo = Math.min(a, b), hi = Math.max(a, b);
          const who = `${LANES[a].name} to ${LANES[b].name}`;
          grid.append(h("div", { class: `cv-msg k-${r.kind} ${b > a ? "right" : "left"}`, role: "listitem", "aria-label": `${who}: ${text}`, style: `grid-row: ${row}; grid-column: ${3 + 2 * lo} / ${3 + 2 * hi}` }, h("span", { class: "cv-msg-label" }, text), h("span", { class: "cv-line", "aria-hidden": "true" })));
        }
        row++;
      }
      LANES.forEach((_, i) => grid.prepend(h("div", { class: "cv-life", "aria-hidden": "true", style: `grid-row: 1 / ${row}; grid-column: ${2 + 2 * i} / ${4 + 2 * i}` })));
      const legend = h("div", { class: "cv-legend" },
        [["relay", "through your Worker"], ["e2e", "inside the encrypted session"], ["stun", "STUN"], ["turn", "TURN"], ["blocked", "blocked or failed"], ["ok", "worked"]].map(([k, t]) => h("span", { class: `k-${k}` }, h("i"), t)));
      return h("div", { class: "cv-card" }, h("h3", null, "How this session connected"), h("p", { class: "cv-small cv-muted" }, "This device's view, oldest first. Times from the first step."), legend, h("div", { class: "cv-scroll" }, grid));
    });
  }

  // ---------- Traffic ----------
  function drawTraffic(s) {
    const p = panels.traffic;
    const kind = pathKind(s);
    section("traffic", p, [hops(s), kind, s.report?.key_exchange, s.report?.direct_verdict, s.state, !!s.report], () => {
      if (!s.report) return h("div", { class: "cv-card" }, h("p", { class: "cv-muted" }, "Pair a device to see which way its traffic goes and who can see what."));
      const kx = s.report.key_exchange ?? "X25519";
      const blocked = kind !== "direct" && (s.report.direct_verdict || s.state === "relay-only");
      const me = s.net?.this, peer = s.net?.peer;
      const flow = h("div", { class: "cv-card" }, h("h3", null, "How traffic flows right now"), hopChain(s, false));
      if (blocked) {
        const a = me?.public ?? "this network", b = peer?.public ?? s.peerAddrs?.[0] ?? "the other network";
        flow.append(h("p", { class: "cv-blocked" }, h("b", null, "Blocked: "), `direct UDP ${a} ⇄ ${b}`, s.report.direct_verdict ? ` · ${s.report.direct_verdict}` : ""));
      }
      const layers = [
        { k: "e2e", t: `QUIC · TLS 1.3 · ${kx}`, d: "end to end: the keys exist only on the two devices, whichever path carries it. Pinned at pairing (PAKE)." },
      ];
      if (s.route === "webrtc") layers.push({ k: "e2e2", t: "WebRTC data channel · DTLS", d: "a second end-to-end layer while WebRTC carries the session." });
      if (kind === "turn") layers.push({ k: "turn", t: "TURN server", d: "sees UDP packets of ciphertext, both public addresses and ports, sizes and timing. Can't read or change them." });
      layers.push({ k: kind === "relay" ? "relay" : "standby", t: kind === "relay" ? "Relay through your Worker (in use)" : "Relay through your Worker (standby)", d: "WSS to Cloudflare, which ends the outer TLS and sees QUIC ciphertext, both IPs and the room id." });
      const enc = h("div", { class: "cv-card" }, h("h3", null, "What is encrypted, and by whom"),
        h("ul", { class: "cv-layers" }, layers.map((l) => h("li", { class: `k-${l.k}` }, h("b", null, l.t), " · ", l.d))));
      const who = [
        ["This network", "this device's addresses, that traffic goes to " + (kind === "turn" ? "the TURN server" : kind === "relay" ? "Cloudflare" : "the other network") + ", sizes and timing", "anything inside the session"],
        ["Your Worker", kind === "relay" ? "both public IPs, the room id, timing, and ciphertext while it relays" : "both public IPs, the room id, timing (it set up the session)", "the pairing code, keys, content"],
        ["STUN server", "this device's public address", "who it talks to, content"],
      ];
      if (kind === "turn") who.push(["TURN server", "both public addresses and ports, sizes and timing", "content, the pairing, device names"]);
      who.push(["The other network", "the other device's traffic, sizes and timing", "anything inside the session"], ["The other device", "everything: it holds the other key", ""]);
      const table = h("div", { class: "cv-card" }, h("h3", null, "Who sees what"),
        h("div", { class: "cv-scroll" }, h("table", { class: "cv-table" },
          h("thead", null, h("tr", null, ["Party", "Sees", "Can't see"].map((x) => h("th", { scope: "col" }, x)))),
          h("tbody", null, who.map(([a, b, c]) => h("tr", null, h("th", { scope: "row" }, a), h("td", null, b), h("td", null, c)))))));
      return h("div", null, flow, enc, table);
    });
  }

  return {
    update(snapshot) {
      snap = snapshot ?? {};
      if (!current) show("summary");
      else draw();
    },
    show: (id) => show(id),
    get tab() {
      return current;
    },
  };
}

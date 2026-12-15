// Network checks a page can run with the browser's own WebRTC: what kind of NAT this
// network has, and which TURN transports get out. No imports, no build step: the HP2P page
// and any app that embeds HP2P (a remote browser, say) load it as it is.
//
//   import { checkNat, checkTurn } from "./netcheck.js";
//   const net = await checkNat();                 // {nat, public, ports, cgnat, udp, ...}
//   const turn = await checkTurn(iceServers);     // one row per TURN URL
//
// Both stay on this device: they only talk to the STUN and TURN servers they are given.

const STUN_DEFAULT = ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:53"];

// 100.64.0.0/10: the addresses ISPs give out behind carrier-grade NAT (RFC 6598).
export const isCgnat = (ip) => {
  const m = /^100\.(\d+)\./.exec(ip ?? "");
  return !!m && Number(m[1]) >= 64 && Number(m[1]) < 128;
};
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fc|fd)/i.test(ip ?? "") || isCgnat(ip);

// One candidate line, parsed: "candidate:1 1 udp 2122 192.168.1.2 5000 typ host raddr ..."
export function parseCandidate(line) {
  const f = String(line ?? "").replace(/^a=/, "").replace(/^candidate:/, "").trim().split(/\s+/);
  if (f.length < 8 || f[6] !== "typ") return null;
  const after = (k) => {
    const i = f.indexOf(k);
    return i >= 0 ? f[i + 1] : undefined;
  };
  let type = f[7];
  if (type === "host" && f[4].endsWith(".local")) type = "host-mdns";
  const tcp = after("tcptype");
  const raddr = after("raddr");
  return {
    type,
    protocol: tcp ? `tcp-${tcp}` : f[2].toLowerCase(),
    address: f[4],
    port: Number(f[5]),
    related: raddr && raddr !== "0.0.0.0" && raddr !== "::" ? `${raddr}:${after("rport")}` : null,
  };
}

// Gather candidates on one peer connection and collect them, with the server URL each
// came from where the browser says, and any ICE candidate errors.
async function gather(config, timeoutMs) {
  const pc = new RTCPeerConnection(config);
  const found = [];
  const errors = [];
  const t0 = performance.now();
  try {
    pc.createDataChannel("hp2p-check");
    const done = new Promise((resolve) => {
      pc.onicecandidate = (e) => {
        if (!e.candidate) return resolve();
        const c = parseCandidate(e.candidate.candidate);
        if (c) found.push({ ...c, url: e.candidate.url ?? e.url ?? null, ms: Math.round(performance.now() - t0) });
      };
      pc.onicegatheringstatechange = () => pc.iceGatheringState === "complete" && resolve();
      setTimeout(resolve, timeoutMs);
    });
    pc.onicecandidateerror = (e) =>
      errors.push({ url: e.url ?? null, code: e.errorCode ?? null, text: e.errorText ?? "", ms: Math.round(performance.now() - t0) });
    await pc.setLocalDescription(await pc.createOffer());
    await done;
  } finally {
    pc.close();
  }
  return { found, errors, ms: Math.round(performance.now() - t0) };
}

// What kind of NAT this network has. One peer connection asks two STUN servers (one server
// on two ports by default) from the same local port: one public port for both means an
// endpoint-independent NAT (hole punching usually works); a port per server means a
// symmetric one (the other device can't guess the port). Returns the same shape the
// library sends to the other device: {nat, public, ports, cgnat, local, udp, side, notes}.
export async function checkNat({ stun = STUN_DEFAULT, timeoutMs = 4000 } = {}) {
  const t = performance.now();
  const { found } = await gather({ iceServers: [{ urls: stun }] }, timeoutMs);
  const hostUdp = found.filter((c) => c.type.startsWith("host") && c.protocol === "udp");
  const srflx = found.filter((c) => c.type === "srflx" && c.protocol === "udp");
  const byIp = new Map();
  for (const c of srflx) {
    if (!byIp.has(c.address)) byIp.set(c.address, new Set());
    byIp.get(c.address).add(c.port);
  }
  const plainLocal = hostUdp.map((c) => c.address).filter((a) => /^\d+\.\d+\.\d+\.\d+$/.test(a));
  const bases = Math.max(1, new Set(hostUdp.map((c) => c.address)).size);
  const ports = [...new Set(srflx.map((c) => c.port))];
  const notes = [];
  let nat = "unknown";
  if (!srflx.length) nat = hostUdp.length ? "udp-blocked" : "unknown";
  else if (srflx.some((c) => plainLocal.includes(c.address))) nat = "open";
  else if ([...byIp.values()].some((p) => p.size > bases)) nat = "symmetric";
  else if (stun.length > 1) nat = "endpoint-independent";
  // A browser shows one candidate per distinct public address, so two servers that saw
  // the same port leave one srflx. Where it says which server each came from, use that.
  const servers = stun.map((url) => ({ url, mapped: srflx.filter((c) => c.url === url).map((c) => `${c.address}:${c.port}`)[0] ?? null }));
  if (byIp.size > 1) notes.push(`STUN saw more than one public IP (${[...byIp.keys()].join(", ")}): more than one way out`);
  const cgnat = plainLocal.some(isCgnat);
  if (cgnat) notes.push("this device's own address is in 100.64.0.0/10: the ISP adds a second NAT (carrier-grade)");
  if (!plainLocal.length && hostUdp.length) notes.push("the browser hides local addresses behind .local names");
  return {
    nat,
    public: srflx[0] ? `${srflx[0].address}:${srflx[0].port}` : null,
    ports,
    cgnat,
    local: plainLocal.find((a) => isPrivate(a)) ?? plainLocal[0] ?? null,
    udp: srflx.length > 0 ? true : hostUdp.length ? false : null,
    side: "browser",
    notes,
    servers,
    ms: Math.round(performance.now() - t),
  };
}

// "turns:turn.example.com:443?transport=tcp" -> {scheme, host, port, transport: "tls"|"tcp"|"udp"}
export function parseTurnUrl(url) {
  const m = /^(turns?):([^:?]+)(?::(\d+))?(?:\?transport=(\w+))?/.exec(url);
  if (!m) return null;
  const transport = m[1] === "turns" ? "tls" : (m[4] ?? "udp").toLowerCase();
  return { scheme: m[1], host: m[2], port: Number(m[3] ?? (m[1] === "turns" ? 5349 : 3478)), transport };
}

// Why a TURN URL gave no relay address, in a line, from the error the browser reported
// (if any), how fast it failed, and the transport.
export function turnReason(u, err, ms, timeoutMs) {
  const where = `${u.transport.toUpperCase()} to port ${u.port}`;
  if (err?.code === 401) return "credentials refused: they may have expired";
  if (err?.code === 403 || err?.code === 486 || err?.code === 508) return `the server refused the allocation (${err.code} ${err.text})`.trim();
  if (err?.code === 701 && ms < 1500) {
    return u.transport === "udp"
      ? `${where} was rejected at once (ICMP unreachable)`
      : `${where} was refused or reset at once: a firewall or proxy that expects plain HTTP`;
  }
  if (err?.code === 701) return `${where} got no answer: filtered by a firewall`;
  if (err?.code) return `error ${err.code}${err.text ? ` ${err.text}` : ""}`;
  if (ms >= timeoutMs - 50) {
    if (u.transport === "tls") return `no answer within ${timeoutMs / 1000} s: TLS on port ${u.port} is blocked or intercepted`;
    return `no answer within ${timeoutMs / 1000} s: ${where} is filtered`;
  }
  return "no relay address came back";
}

const ORDER = { udp: 0, tcp: 1, tls: 2 };

// Try each TURN URL on its own (relay-only gathering), so each transport and port is tested
// apart. `iceServers` as WebRTC takes them, with credentials. One row per URL:
// {url, transport, port, ok, ms, relay, mapped, error, reason}. `mapped` is this network's
// public address as the TURN server saw it, where the browser shows it.
export async function checkTurn(iceServers, { timeoutMs = 6000, onRow } = {}) {
  const jobs = [];
  for (const s of iceServers ?? []) {
    const urls = Array.isArray(s.urls) ? s.urls : [s.urls];
    for (const url of urls) {
      const u = parseTurnUrl(url ?? "");
      if (u) jobs.push({ server: s, url, u });
    }
  }
  jobs.sort((a, b) => ORDER[a.u.transport] - ORDER[b.u.transport] || a.u.port - b.u.port);
  return Promise.all(
    jobs.map(async ({ server, url, u }) => {
      const row = { url, transport: u.transport, port: u.port, host: u.host, ok: false, ms: null, relay: null, mapped: null, error: null, reason: "testing" };
      onRow?.(row);
      try {
        const g = await gather(
          { iceServers: [{ urls: [url], username: server.username, credential: server.credential }], iceTransportPolicy: "relay" },
          timeoutMs,
        );
        const relay = g.found.find((c) => c.type === "relay");
        const err = g.errors.find((e) => !e.url || e.url === url) ?? g.errors[0] ?? null;
        if (relay) {
          Object.assign(row, { ok: true, ms: relay.ms, relay: `${relay.address}:${relay.port}`, mapped: relay.related, reason: "works" });
        } else {
          Object.assign(row, { ms: err?.ms ?? g.ms, error: err ? { code: err.code, text: err.text } : null });
          row.reason = turnReason(u, err, row.ms, timeoutMs);
        }
      } catch (e) {
        row.reason = `couldn't test: ${e.message ?? e}`;
      }
      onRow?.(row);
      return row;
    }),
  );
}

// End-to-end checks against a running `wrangler dev`, with telemetry turned on:
//   npm run dev:test      (the Worker with TELEMETRY bound, http://127.0.0.1:8787)
//   npm run reader:test   (test/reader: reads telemetry by script name, http://127.0.0.1:8790)
//   node test/worker.test.mjs [base-url] [reader-url] [plain-url]
// With a plain-url (the template as shipped, `npm run dev -- --port 8788`), it also checks
// that a Worker without TELEMETRY keeps nothing and has no admin routes.
// Covers: iroh relay handshake (v3 and v2), datagram routing between a WebSocket client and
// an HTTPS-polling client, bad signatures, EndpointGone, ICE hand-out, pairing mailbox,
// connection reports and the telemetry summary. End-to-end checks with real iroh clients are
// hp2p-node and test/browser-in-node.mjs (see the README).

import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import assert from "node:assert/strict";

const BASE = process.argv[2] ?? "http://127.0.0.1:8787";
const READER = process.argv[3] ?? "http://127.0.0.1:8790";
const PLAIN = process.argv[4];
const WS_BASE = BASE.replace(/^http/, "ws");
const te = new TextEncoder();
const hex = (b) => Buffer.from(b).toString("hex");
const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

function varint(n) {
  if (n < 64) return Uint8Array.of(n);
  return Uint8Array.of(0x40 | (n >> 8), n & 0xff);
}
function cat(...parts) {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
function parse(buf) {
  const b = new Uint8Array(buf);
  const len = 1 << (b[0] >> 6);
  let t = b[0] & 0x3f;
  for (let i = 1; i < len; i++) t = t * 256 + b[i];
  return { type: t, payload: b.subarray(len) };
}
function signChallenge(sk, challenge, relayUrl, version) {
  const msg =
    version === "iroh-relay-v3"
      ? blake3(cat(challenge, te.encode(relayUrl)), { context: te.encode("iroh-relay handshake v3 challenge signature") })
      : blake3(challenge, { context: te.encode("iroh-relay handshake v1 challenge signature") });
  return ed25519.sign(msg, sk);
}
function clientAuth(sk, challenge, relayUrl, version) {
  const pk = ed25519.getPublicKey(sk);
  return cat(varint(1), pk, Uint8Array.of(64), signChallenge(sk, challenge, relayUrl, version));
}

class Queue {
  items = [];
  waiters = [];
  push(x) {
    const w = this.waiters.shift();
    w ? w(x) : this.items.push(x);
  }
  next(ms = 5000) {
    if (this.items.length) return Promise.resolve(this.items.shift());
    return new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error("timeout waiting for frame")), ms);
      this.waiters.push((x) => {
        clearTimeout(t);
        res(x);
      });
    });
  }
}

async function wsClient(room, { version = "iroh-relay-v3", badSig = false, sk = ed25519.utils.randomPrivateKey() } = {}) {
  const relayUrl = `${BASE}/p/${room}/`;
  const ws = new WebSocket(`${WS_BASE}/p/${room}/relay`, [version]);
  ws.binaryType = "arraybuffer";
  const q = new Queue();
  ws.onmessage = (ev) => q.push(parse(ev.data));
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = rej;
  });
  assert.equal(ws.protocol, version, "server echoes the negotiated protocol");
  const ch = await q.next();
  assert.equal(ch.type, 0, "first frame is ServerChallenge");
  const auth = clientAuth(sk, ch.payload.slice(0, 16), relayUrl, version);
  if (badSig) auth[auth.length - 1] ^= 0xff;
  ws.send(auth);
  const res = await q.next();
  return { ws, q, sk, id: ed25519.getPublicKey(sk), res };
}

async function pollClient(room, sk = ed25519.utils.randomPrivateKey()) {
  const open = await (await fetch(`${BASE}/p/${room}/poll/open`, { method: "POST" })).json();
  const recv = async (wait = 2000) => {
    const r = await fetch(`${BASE}/p/${room}/poll/recv?sid=${open.sid}&wait=${wait}`);
    const b = new Uint8Array(await r.arrayBuffer());
    const out = [];
    const dv = new DataView(b.buffer);
    for (let o = 0; o + 4 <= b.length; ) {
      const len = dv.getUint32(o);
      out.push(parse(b.slice(o + 4, o + 4 + len)));
      o += 4 + len;
    }
    return out;
  };
  const send = (...frames) => {
    const body = cat(
      ...frames.flatMap((f) => {
        const h = new Uint8Array(4);
        new DataView(h.buffer).setUint32(0, f.length);
        return [h, f];
      }),
    );
    return fetch(`${BASE}/p/${room}/poll/send?sid=${open.sid}`, { method: "POST", body });
  };
  const [ch] = await recv();
  assert.equal(ch.type, 0);
  await send(clientAuth(sk, ch.payload.slice(0, 16), open.relayUrl, open.version));
  const after = await recv();
  return { sk, id: ed25519.getPublicKey(sk), recv, send, after, open };
}

const datagram = (dst, bytes) => cat(varint(4), dst, Uint8Array.of(0), bytes);

// A pairing mailbox comes only from a knock on an invite whose device is online.
async function newMailbox() {
  const { id, token } = await (await fetch(`${BASE}/invite/allocate`, { method: "POST", body: JSON.stringify({ ttl_s: 600 }) })).json();
  const host = new WebSocket(`${WS_BASE}/invite/${id}/host?token=${token}`);
  await new Promise((res, rej) => ((host.onopen = res), (host.onerror = rej)));
  const r = await fetch(`${BASE}/invite/${id}/knock`, { method: "POST", body: JSON.stringify({ kind: "words" }) });
  const { nameplate } = await r.json();
  await fetch(`${BASE}/invite/${id}/revoke?token=${token}`, { method: "POST" });
  host.close();
  return nameplate;
}

// A room exists only once a pairing completes: two sides of a mailbox report the same room
// and each other's endpoint ids, and the mailbox mints it. Returns the room and both keys.
async function mintRoom() {
  const ska = ed25519.utils.randomPrivateKey();
  const skb = ed25519.utils.randomPrivateKey();
  const [a, b] = [hex(ed25519.getPublicKey(ska)), hex(ed25519.getPublicKey(skb))];
  const room = randHex(16);
  const nameplate = await newMailbox();
  const side = async () => {
    const ws = new WebSocket(`${WS_BASE}/pair/${nameplate}`);
    const q = new Queue();
    ws.onmessage = (ev) => q.push(JSON.parse(ev.data));
    await new Promise((res, rej) => ((ws.onopen = res), (ws.onerror = rej)));
    return { ws, q };
  };
  const x = await side();
  const y = await side();
  x.ws.send(JSON.stringify({ type: "outcome", result: "ok", room, me: a, peer: b }));
  y.ws.send(JSON.stringify({ type: "outcome", result: "ok", room, me: b, peer: a }));
  for (const s of [x, y]) {
    let m;
    do m = await s.q.next(); while (m.type !== "minted");
  }
  x.ws.close();
  y.ws.close();
  return { room, ska, skb };
}

const tests = [];
const test = (name, fn) => tests.push({ name, fn });

test("WebSocket client authenticates (v3, bound to relay URL)", async () => {
  const { room, ska } = await mintRoom();
  const a = await wsClient(room, { sk: ska });
  assert.equal(a.res.type, 2, "ServerConfirmsAuth");
  assert.equal((await a.q.next()).type, 13, "then Status(Healthy)");
  a.ws.close();
});

test("v2 client authenticates (challenge not bound to URL)", async () => {
  const { room, ska } = await mintRoom();
  const a = await wsClient(room, { version: "iroh-relay-v2", sk: ska });
  assert.equal(a.res.type, 2);
  a.ws.close();
});

test("bad signature is denied", async () => {
  const a = await wsClient(randHex(16), { badSig: true });
  assert.equal(a.res.type, 3, "ServerDeniesAuth");
  const len = a.res.payload[0];
  assert.match(new TextDecoder().decode(a.res.payload.subarray(1, 1 + len)), /signature/);
  a.ws.close();
});

test("datagrams route WebSocket <-> HTTPS polling, then EndpointGone", async () => {
  const { room, ska, skb } = await mintRoom();
  const a = await wsClient(room, { sk: ska });
  await a.q.next(); // status
  const p = await pollClient(room, skb);
  assert.deepEqual(
    p.after.map((f) => f.type),
    [2, 13],
    "polling client gets ServerConfirmsAuth + Status",
  );
  // ws -> poll
  a.ws.send(datagram(p.id, te.encode("hello poller")));
  const got = await p.recv();
  assert.equal(got[0].type, 6, "RelayToClientDatagram");
  assert.deepEqual(got[0].payload.slice(0, 32), a.id, "carries the sender's endpoint id");
  assert.equal(new TextDecoder().decode(got[0].payload.slice(33)), "hello poller");
  // poll -> ws, with a long-poll waiting on the other side first
  const longPoll = p.recv(5000);
  await p.send(datagram(a.id, te.encode("hello websocket")));
  const f = await a.q.next();
  assert.equal(f.type, 6);
  assert.deepEqual(f.payload.slice(0, 32), p.id);
  assert.equal(new TextDecoder().decode(f.payload.slice(33)), "hello websocket");
  // ws -> poll while a recv is held open
  a.ws.send(datagram(p.id, te.encode("pushed")));
  const pushed = await longPoll;
  assert.equal(new TextDecoder().decode(pushed[0].payload.slice(33)), "pushed");
  // Ping/pong over polling
  await p.send(cat(varint(9), Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8)));
  const pong = await p.recv();
  assert.equal(pong[0].type, 10);
  // Disconnect -> EndpointGone to the other side
  a.ws.close();
  const gone = await p.recv(5000);
  assert.equal(gone[0]?.type, 8, "EndpointGone");
  assert.deepEqual(gone[0].payload.slice(0, 32), a.id);
});

const denial = (res) => new TextDecoder().decode(res.payload.subarray(1, 1 + res.payload[0]));

test("a room admits only the two devices that paired, and only once it's minted", async () => {
  // Nobody paired into this room: it admits no one.
  const stray = await wsClient(randHex(16));
  assert.equal(stray.res.type, 3, "unminted room denied");
  assert.match(denial(stray.res), /unknown room/);
  stray.ws.close();
  const { room, ska, skb } = await mintRoom();
  const a = await wsClient(room, { sk: ska });
  const b = await wsClient(room, { sk: skb });
  assert.equal(a.res.type, 2);
  assert.equal(b.res.type, 2);
  const c = await wsClient(room);
  assert.equal(c.res.type, 3, "a third endpoint is denied");
  assert.match(denial(c.res), /not a member/);
  for (const x of [a, b, c]) x.ws.close();
});

test("ICE servers only for room members with a fresh signature", async () => {
  const { room, ska } = await mintRoom();
  const a = await wsClient(room, { sk: ska });
  const ts = Math.floor(Date.now() / 1000);
  const sig = ed25519.sign(te.encode(`hp2p-ice:${BASE}/p/${room}/:${ts}`), a.sk);
  const ok = await fetch(`${BASE}/p/${room}/ice?id=${hex(a.id)}&ts=${ts}&sig=${hex(sig)}`);
  assert.equal(ok.status, 200);
  const j = await ok.json();
  assert.ok(j.iceServers[0].urls[0].startsWith("stun:"));
  const stranger = ed25519.utils.randomPrivateKey();
  const bad = await fetch(
    `${BASE}/p/${room}/ice?id=${hex(ed25519.getPublicKey(stranger))}&ts=${ts}&sig=${hex(sig)}`,
  );
  assert.equal(bad.status, 403);
  a.ws.close();
});

test("pairing mailbox passes messages and records the outcome", async () => {
  assert.equal((await fetch(`${BASE}/pair/allocate`, { method: "POST" })).status, 404, "no mailboxes without an invite");
  const nameplate = await newMailbox();
  assert.match(String(nameplate), /^\d+$/);
  const join = async () => {
    const ws = new WebSocket(`${WS_BASE}/pair/${nameplate}`);
    const q = new Queue();
    ws.onmessage = (ev) => q.push(JSON.parse(ev.data));
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });
    return { ws, q };
  };
  const a = await join();
  assert.equal((await a.q.next()).side, 0);
  a.ws.send(JSON.stringify({ type: "msg", phase: "pake", body: "aa" })); // held until B arrives
  const b = await join();
  assert.equal((await b.q.next()).side, 1);
  assert.deepEqual(await b.q.next(), { type: "msg", phase: "pake", body: "aa" });
  assert.equal((await a.q.next()).type, "peer_joined");
  b.ws.send(JSON.stringify({ type: "msg", phase: "pake", body: "bb" }));
  assert.deepEqual(await a.q.next(), { type: "msg", phase: "pake", body: "bb" });
  // Reports that don't agree mint nothing (and say nothing).
  const [x, y] = [randHex(32), randHex(32)];
  a.ws.send(JSON.stringify({ type: "outcome", result: "ok", room: randHex(16), me: x, peer: y }));
  b.ws.send(JSON.stringify({ type: "outcome", result: "ok", room: randHex(16), me: y, peer: x }));
  await new Promise((r) => setTimeout(r, 300));
  const third = new WebSocket(`${WS_BASE}/pair/${nameplate}`);
  const opened = await new Promise((res) => {
    third.onopen = () => res(true);
    third.onerror = () => res(false);
  });
  assert.equal(opened, false, "a used code can't be joined again");
});

test("invite: the inviter's lobby gets each knock with a fresh mailbox, until it's revoked", async () => {
  const r = await fetch(`${BASE}/invite/allocate`, { method: "POST", body: JSON.stringify({ ttl_s: 600 }) });
  const { id, token, expires_at } = await r.json();
  assert.match(id, /^\d{4,8}$/);
  assert.ok(expires_at > Date.now() / 1000 + 500);
  // A joiner can be quicker than the lobby: a knock on a fresh invite, before the inviter's
  // lobby connects, is held for it rather than turned away as offline.
  const knock = () => fetch(`${BASE}/invite/${id}/knock`, { method: "POST", body: JSON.stringify({ kind: "words" }) });
  const early = await knock();
  assert.equal(early.status, 200, "a knock just after the invite is made waits for the lobby");
  const k0 = await early.json();
  // A wrong token can't host it.
  const wrong = await fetch(`${BASE}/invite/${id}/wait?token=nope&wait=0`);
  assert.equal(wrong.status, 404);
  const host = new WebSocket(`${WS_BASE}/invite/${id}/host?token=${token}`);
  const q = new Queue();
  host.onmessage = (ev) => q.push(JSON.parse(ev.data));
  await new Promise((res, rej) => ((host.onopen = res), (host.onerror = rej)));
  assert.equal((await q.next()).nameplate, k0.nameplate, "the early knock reaches the lobby when it opens");
  host.send('{"type":"ping"}');
  assert.equal((await q.next()).type, "pong", "pings answered (without waking the lobby)");
  const k1 = await (await knock()).json();
  const got = await q.next();
  assert.equal(got.type, "knock");
  assert.equal(got.nameplate, k1.nameplate);
  assert.equal(got.kind, "words");
  const k2 = await (await knock()).json();
  assert.notEqual(k2.nameplate, k1.nameplate, "each knock gets its own mailbox");
  assert.equal((await q.next()).nameplate, k2.nameplate);
  assert.equal((await fetch(`${BASE}/invite/${id}/revoke?token=${token}`, { method: "POST" })).status, 204);
  assert.equal((await q.next()).type, "gone");
  assert.equal((await knock()).status, 404, "a revoked invite is gone");
});

test("security key group: only the token's holders list, host and knock; knocks reach one device", async () => {
  const token = randHex(32);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", Buffer.from(token, "hex")));
  const group = hex(digest.slice(0, 16));
  const url = (a, q = "") => `${BASE}/key/${group}/${a}?token=${token}${q}`;
  assert.equal((await fetch(`${BASE}/key/config`)).status, 200);
  assert.equal((await (await fetch(url("devices"))).json()).length, 0, "a new group is empty");
  // Another token for this group is refused everywhere.
  const other = randHex(32);
  assert.equal((await fetch(`${BASE}/key/${group}/devices?token=${other}`)).status, 403);
  assert.equal((await fetch(`${BASE}/key/${group}/knock?token=${other}`, { method: "POST", body: "{}" })).status, 403);
  // Two devices: one with a lobby socket, one polling.
  const [a, b] = [randHex(8), randHex(8)];
  const sock = new WebSocket(`${WS_BASE}/key/${group}/host?token=${token}&dev=${a}&name=c2VhbGVk`);
  const q = new Queue();
  sock.onmessage = (ev) => q.push(JSON.parse(ev.data));
  await new Promise((res, rej) => ((sock.onopen = res), (sock.onerror = rej)));
  assert.deepEqual(await (await fetch(url("wait", `&dev=${b}&name=b3RoZXI&wait=0`))).json(), []);
  const list = await (await fetch(url("devices"))).json();
  assert.equal(list.length, 2);
  assert.ok(list.every((d) => d.online));
  assert.equal(list.find((d) => d.id === a).name, "c2VhbGVk", "names are kept as sealed");
  const knock = (dev, extra = {}) => fetch(url("knock"), { method: "POST", body: JSON.stringify({ dev, ...extra }) });
  const k = await (await knock(a, { from: b, temp: true })).json();
  const got = await q.next();
  assert.deepEqual(got, { type: "knock", nameplate: k.nameplate, from: b, temp: true });
  // A knock for the polling device waits for its next poll, not on the other's socket.
  const k2 = await (await knock(b)).json();
  const polled = await (await fetch(url("wait", `&dev=${b}&name=b3RoZXI&wait=0`))).json();
  assert.equal(polled[0].nameplate, k2.nameplate);
  assert.equal(polled[0].temp, false);
  assert.equal((await knock(randHex(8))).status, 404, "unknown device");
  // Leaving: the socket is told and closed, and it's off the list.
  assert.equal((await fetch(url("forget"), { method: "POST", body: JSON.stringify({ dev: a }) })).status, 204);
  assert.equal((await q.next()).type, "gone");
  assert.deepEqual((await (await fetch(url("devices"))).json()).map((d) => d.id), [b]);
});

test("device group state: kept for the token's holders, in chunks, replaced whole", async () => {
  const token = randHex(32);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", Buffer.from(token, "hex")));
  const group = hex(digest.slice(0, 16));
  const url = `${BASE}/key/${group}/state?token=${token}`;
  assert.equal((await fetch(url)).status, 404, "nothing kept yet");
  assert.equal((await fetch(url, { method: "POST", body: "not json" })).status, 400);
  assert.equal((await fetch(`${BASE}/key/${group}/state?token=${randHex(32)}`)).status, 403);
  // Bigger than one Durable Object value (128 KiB), so it's kept in chunks.
  const big = JSON.stringify({ rosters: [{ body: "x".repeat(300 * 1024) }], certs: [], revoked: [] });
  assert.equal((await fetch(url, { method: "POST", body: big })).status, 204);
  assert.equal(await (await fetch(url)).text(), big);
  const small = JSON.stringify({ rosters: [], certs: [], revoked: [] });
  assert.equal((await fetch(url, { method: "POST", body: small })).status, 204);
  assert.equal(await (await fetch(url)).text(), small, "a smaller copy replaces it whole");
  assert.equal((await fetch(url, { method: "POST", body: "x".repeat(2 * 1024 * 1024 + 1) })).status, 413);
});

test("pairing mailbox works over HTTPS polling (WebSocket on the other side)", async () => {
  const nameplate = await newMailbox();
  const ws = new WebSocket(`${WS_BASE}/pair/${nameplate}`);
  const q = new Queue();
  ws.onmessage = (ev) => q.push(JSON.parse(ev.data));
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = rej;
  });
  assert.equal((await q.next()).side, 0);
  const j = await (await fetch(`${BASE}/pair/${nameplate}/join`, { method: "POST" })).json();
  assert.equal(j.side, 1);
  assert.ok(j.token);
  const send = (m) =>
    fetch(`${BASE}/pair/${nameplate}/send?token=${j.token}`, { method: "POST", body: JSON.stringify(m) });
  const recv = async () =>
    (await (await fetch(`${BASE}/pair/${nameplate}/recv?token=${j.token}&wait=5000`)).json()).map((x) => JSON.parse(x));
  ws.send(JSON.stringify({ type: "msg", phase: "pake", body: "aa" }));
  assert.equal((await q.next()).type, "peer_joined");
  const got = await recv();
  assert.deepEqual(got.find((m) => m.type === "msg"), { type: "msg", phase: "pake", body: "aa" });
  assert.equal((await send({ type: "msg", phase: "pake", body: "bb" })).status < 300, true);
  assert.deepEqual(await q.next(), { type: "msg", phase: "pake", body: "bb" });
  const bad = await fetch(`${BASE}/pair/${nameplate}/recv?token=wrong&wait=10`);
  assert.ok(bad.status >= 400, "a wrong token is refused");
  ws.close();
});

test("connection report is sanitised and summarised", async () => {
  const room = randHex(16);
  const r = await fetch(`${BASE}/p/${room}/report`, {
    method: "POST",
    body: JSON.stringify({
      pairing: "b2w",
      side: "browser",
      started_on: "relay-ws",
      selected: "webrtc-srflx",
      first_byte_ms: 180,
      upgrade_ms: 900,
      secret: "should be dropped",
      routes: [
        { route: "relay-ws", state: "ok", rtt_ms: 40 },
        { route: "webrtc-host", state: "blocked", reason: "no shared LAN" },
        { route: "webrtc-srflx", state: "selected", rtt_ms: 18 },
        { route: "turn-udp", state: "skipped" },
      ],
      key_exchange: "X25519MLKEM768",
    }),
  });
  assert.equal(r.status, 204);
  const t = await (
    await fetch(`${READER}/summary?recent=200`)
  ).json();
  assert.ok(t.summary.sessions.selected_route["webrtc-srflx"] >= 1);
  assert.ok(t.summary.sessions.key_exchange["X25519MLKEM768"] >= 1);
  assert.ok(t.summary.sessions.blocked_routes["webrtc-host"]["no shared LAN"] >= 1);
  assert.ok(t.summary.relay.sessions >= 1, "relay sessions recorded on disconnect");
  assert.ok(t.summary.pairing.paired >= 1);
  const rep = t.recent.find((e) => e.kind === "connection_report");
  assert.equal(rep.secret, undefined, "unknown fields are dropped");
  assert.equal((await fetch(`${BASE}/admin/telemetry`)).headers.get("content-type")?.includes("json") ?? false, false, "no admin route");
});

test("a session's reports and errors are kept together", async () => {
  const room = randHex(16);
  const run = randHex(6);
  const ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
  const r = await fetch(`${BASE}/p/${room}/report`, {
    method: "POST",
    headers: { "user-agent": ua },
    body: JSON.stringify({
      session: run, pairing: "b2w", side: "browser", role: "join", outcome: "failed", failure: "udp blocked!", final: true,
      started_on: "relay-ws", selected: "", bytes_sent: 1200, bytes_recv: 3400,
      routes: [{ route: "webrtc-srflx", state: "failed", reason: "timeout", at_ms: 5012.7 }],
      state: "relay-only",
      history: [{ state: "relay", at_ms: 0 }, { state: "upgrading", at_ms: 400, why: "via 203.0.113.7:3478" }, { state: "relay-only", at_ms: 5013 }],
    }),
  });
  assert.equal(r.status, 204);
  await fetch(`${BASE}/errors`, { method: "POST", body: JSON.stringify({ code: "test.session", session: run, message: "x" }) });
  const s = await (await fetch(`${READER}/session?id=${run}`)).json();
  assert.equal(s.reports.length, 1);
  assert.equal(s.errors.length, 1);
  const rep = s.reports[0];
  assert.equal(rep.outcome, "failed");
  assert.equal(rep.failure, "udp_blocked_");
  assert.equal(rep.routes[0].at_ms, 5013);
  assert.equal(rep.state, "relay-only");
  assert.equal(rep.history.length, 3);
  assert.ok(!rep.history[1].why.includes("203.0.113.7"), "reasons for a step are scrubbed");
  assert.deepEqual(rep.device, { os: "iOS", browser: "Safari", class: "phone" });
  const list = await (await fetch(`${READER}/sessions`)).json();
  assert.ok(list.some((x) => x.session === run && x.bytes_recv === 3400));
});

test("error reports are scrubbed and grouped by code", async () => {
  const run = randHex(6);
  const post = (body) =>
    fetch(`${BASE}/errors`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  for (let i = 0; i < 2; i++) {
    const r = await post({
      code: "test.boom",
      component: "daemon",
      version: "0.1.0",
      platform: "linux-x86_64",
      stage: "relay",
      session: run,
      message: "connect to 203.0.113.7:443 and [2001:db8::1]:9000 with code 4-apple-river failed",
      log: ["+0.1s key " + "ab".repeat(32), "+0.2s https://x.example/p/room?token=secret", "+0.3s mail me@example.com"],
      secret: "drop me",
    });
    assert.equal(r.status, 204);
  }
  assert.equal((await post({ message: "no code" })).status, 400);
  assert.equal((await fetch(`${BASE}/errors`, { method: "POST", body: "{" })).status, 400);
  const e = await (
    await fetch(`${READER}/errors?hours=1&code=test.boom`)
  ).json();
  const g = e.groups.find((x) => x.code === "test.boom");
  assert.ok(g && g.count >= 2 && g.components.daemon >= 2 && g.stages.relay >= 2);
  const x = e.recent.find((r) => r.session === run);
  const all = JSON.stringify(x);
  for (const bad of ["203.0.113.7", "2001:db8", "4-apple-river", "ab".repeat(12), "token=secret", "me@example.com", "drop me"]) {
    assert.ok(!all.includes(bad), `stored report leaks ${bad}: ${all}`);
  }
  assert.ok(x.message.includes("<ip>") && x.message.includes("<code>"));
  const t = await (await fetch(`${READER}/summary`)).json();
  assert.ok(t.summary.errors["test.boom"] >= 2);
});

if (PLAIN) {
  test("the template as shipped keeps no telemetry and has no admin routes", async () => {
    const r = await fetch(`${PLAIN}/errors`, { method: "POST", body: JSON.stringify({ code: "plain.boom" }) });
    assert.equal(r.status, 204, "reports are accepted and dropped");
    const room = randHex(16);
    assert.equal((await fetch(`${PLAIN}/p/${room}/report`, { method: "POST", body: "{}" })).status, 204);
    for (const path of ["/admin", "/admin/telemetry", "/admin/errors", "/admin.html"]) {
      const a = await fetch(`${PLAIN}${path}`);
      const body = await a.text();
      assert.ok(!/telemetry|errors by code|admin token/i.test(body), `${path} serves an admin page or data`);
    }
    assert.equal((await fetch(`${PLAIN}/health`)).status, 200);
  });
}

let failed = 0;
for (const t of tests) {
  try {
    await t.fn();
    console.log(`ok   ${t.name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${t.name}\n     ${e?.stack ?? e}`);
  }
}
console.log(failed ? `${failed} failed` : `all ${tests.length} passed`);
process.exit(failed ? 1 : 0);

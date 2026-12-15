// Room: one Durable Object per paired group of devices.
//
// It is an iroh relay (iroh-relay protocol v1-v3) that both ends of a pairing use as their
// home relay, at https://<worker>/p/<room>/. Every session starts here, over a WebSocket
// on 443; a plain-HTTPS long-polling variant serves networks whose proxies break
// WebSockets. The room only ever sees iroh's QUIC packets, which are end to end encrypted
// between the endpoints: it routes them by endpoint id and counts bytes.

import { DurableObject } from "cloudflare:workers";
import {
  FrameType,
  Status,
  canonicalRelayUrl,
  endpointGoneFrame,
  hex,
  parseClientAuth,
  parseFrame,
  pickVersion,
  pongFrame,
  serverChallengeFrame,
  serverConfirmsAuthFrame,
  serverDeniesAuthFrame,
  statusFrame,
  toRelayToClient,
  unhex,
  utf8,
  verifyClientAuth,
  type ProtocolVersion,
} from "./relay-proto";
import { ed25519 } from "@noble/curves/ed25519";
import type { Env } from "./index";
import { telemetry } from "./telemetry";

const MAX_MEMBERS = 8; // distinct endpoint ids a room from before minting may hold
// A room nobody has connected to for this long is deleted: its two devices pair again.
// Each connection pushes it back (at most one storage write a day).
const ROOM_IDLE_MS = 90 * 86400 * 1000;
const SEEN_EVERY_MS = 86400 * 1000;
const POLL_IDLE_MS = 45_000; // a polling session with no request for this long is dropped
const POLL_MAX_WAIT_MS = 25_000; // longest a recv request is held open
const MAX_POLL_QUEUE_BYTES = 4 * 1024 * 1024;
const MAX_POLL_SESSIONS = 16; // per room
const DEFAULT_RELAY_DAILY_MB = 1024; // relayed bytes per room per UTC day; direct paths don't count

type Transport = "websocket" | "polling";

interface Meta {
  phase: "challenge" | "ready";
  challenge: string; // hex
  version: ProtocolVersion;
  relayUrl: string; // canonical, for v3 signatures
  endpointId?: string; // hex, once authenticated
  connectedAt: number;
  authedAt?: number;
  bytesIn: number;
  bytesOut: number;
  country?: string;
  asn?: number;
}

interface PollSession {
  sid: string;
  meta: Meta;
  queue: Uint8Array[];
  queuedBytes: number;
  waiter: ((frames: Uint8Array[]) => void) | null;
  lastSeen: number;
}

/** Cloudflare Realtime TURN's transports (its docs list these six plus port 53). */
const TURN_URLS = [
  "turn:turn.cloudflare.com:3478?transport=udp",
  "turn:turn.cloudflare.com:443?transport=udp",
  "turn:turn.cloudflare.com:3478?transport=tcp",
  "turn:turn.cloudflare.com:80?transport=tcp",
  "turns:turn.cloudflare.com:5349?transport=tcp",
  "turns:turn.cloudflare.com:443?transport=tcp",
];

export class Room extends DurableObject<Env> {
  private polls = new Map<string, PollSession>();
  // Byte counters for hibernatable sockets, flushed into the socket attachment now and then.
  private counters = new Map<WebSocket, { in: number; out: number; n: number }>();
  // Relay budget for today: bytes routed between members, persisted now and then.
  private day = "";
  private dayBytes = 0;
  private dayUnsaved = 0;
  private overBudget = false;

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const sub = url.pathname.replace(/^\/p\/[^/]+\//, "");
    const cf = (request as any).cf ?? {};
    const fwdProto = request.headers.get("x-forwarded-proto");

    if (sub === "relay") return this.acceptWebSocket(request, cf, fwdProto);
    if (sub === "poll/open" && request.method === "POST") return this.pollOpen(request, cf, fwdProto);
    if (sub === "poll/send" && request.method === "POST") return this.pollSend(url, request);
    if (sub === "poll/recv" && request.method === "GET") return this.pollRecv(url);
    if (sub === "ice" && request.method === "GET") return this.ice(url, request, fwdProto);
    if (sub === "members" && request.method === "GET") {
      return Response.json({ members: await this.members() });
    }
    return new Response("not found", { status: 404 });
  }

  // ---------------------------------------------------------------- WebSocket transport

  private acceptWebSocket(request: Request, cf: any, fwdProto: string | null): Response {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade", { status: 426 });
    }
    const offered = request.headers.get("sec-websocket-protocol");
    const version = pickVersion(offered);
    if (!version) return new Response("unsupported relay protocol version", { status: 400 });

    const { 0: client, 1: server } = new WebSocketPair();
    const challenge = crypto.getRandomValues(new Uint8Array(16));
    const meta: Meta = {
      phase: "challenge",
      challenge: hex(challenge),
      version,
      relayUrl: canonicalRelayUrl(request.url, fwdProto),
      connectedAt: Date.now(),
      bytesIn: 0,
      bytesOut: 0,
      country: cf.country,
      asn: cf.asn,
    };
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(meta);
    // Our Worker can't export TLS keying material, so we always use the challenge route.
    server.send(serverChallengeFrame(challenge));

    const headers = new Headers();
    if (offered) headers.set("Sec-WebSocket-Protocol", version);
    return new Response(null, { status: 101, webSocket: client, headers });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === "string") {
      ws.close(1003, "binary frames only");
      return;
    }
    const msg = new Uint8Array(message);
    const meta = ws.deserializeAttachment() as Meta;
    this.count(ws, msg.length, 0);
    const replies = await this.handleFrame(meta, msg, (m) => ws.serializeAttachment(m), ws);
    for (const r of replies) this.sendWs(ws, r);
  }

  async webSocketClose(ws: WebSocket, code: number): Promise<void> {
    await this.onDisconnect(ws.deserializeAttachment() as Meta, "websocket", ws);
    try {
      ws.close(code, "bye");
    } catch {}
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.onDisconnect(ws.deserializeAttachment() as Meta, "websocket", ws);
  }

  private sendWs(ws: WebSocket, frame: Uint8Array) {
    try {
      ws.send(frame);
      this.count(ws, 0, frame.length);
    } catch {}
  }

  private count(ws: WebSocket, inB: number, outB: number) {
    let c = this.counters.get(ws);
    if (!c) this.counters.set(ws, (c = { in: 0, out: 0, n: 0 }));
    c.in += inB;
    c.out += outB;
    if (++c.n >= 256) this.flushCounters(ws);
  }

  private flushCounters(ws: WebSocket): Meta {
    const meta = ws.deserializeAttachment() as Meta;
    const c = this.counters.get(ws);
    if (c) {
      meta.bytesIn += c.in;
      meta.bytesOut += c.out;
      this.counters.set(ws, { in: 0, out: 0, n: 0 });
      ws.serializeAttachment(meta);
    }
    return meta;
  }

  // ---------------------------------------------------------------- HTTPS polling transport
  //
  // Same frames as the WebSocket, carried in HTTP bodies as a sequence of
  // (u32 big-endian length, frame) records:
  //   POST poll/open           -> {sid}; the first recv returns the ServerChallenge frame
  //   POST poll/send?sid=..    body = records (the first must be ClientAuth)
  //   GET  poll/recv?sid=..&wait=ms  -> records, held open until something arrives or wait ends

  private pollOpen(request: Request, cf: any, fwdProto: string | null): Response {
    this.expirePolls();
    if (this.polls.size >= MAX_POLL_SESSIONS) return new Response("too many polling sessions", { status: 429 });
    const sid = hex(crypto.getRandomValues(new Uint8Array(16)));
    const challenge = crypto.getRandomValues(new Uint8Array(16));
    const v = request.headers.get("x-iroh-relay-version");
    const version = (v ? pickVersion(v) : "iroh-relay-v3") ?? "iroh-relay-v3";
    const meta: Meta = {
      phase: "challenge",
      challenge: hex(challenge),
      version,
      relayUrl: canonicalRelayUrl(request.url.replace(/poll\/open$/, ""), fwdProto),
      connectedAt: Date.now(),
      bytesIn: 0,
      bytesOut: 0,
      country: cf.country,
      asn: cf.asn,
    };
    const s: PollSession = { sid, meta, queue: [], queuedBytes: 0, waiter: null, lastSeen: Date.now() };
    this.polls.set(sid, s);
    this.pollPush(s, serverChallengeFrame(challenge));
    return Response.json({ sid, version, relayUrl: meta.relayUrl });
  }

  private async pollSend(url: URL, request: Request): Promise<Response> {
    const s = this.polls.get(url.searchParams.get("sid") ?? "");
    if (!s) return new Response("unknown session", { status: 410 });
    s.lastSeen = Date.now();
    const body = new Uint8Array(await request.arrayBuffer());
    s.meta.bytesIn += body.length;
    for (const f of unrecords(body)) {
      const replies = await this.handleFrame(s.meta, f, (m) => (s.meta = m), s);
      for (const r of replies) this.pollPush(s, r);
    }
    return new Response(null, { status: 204 });
  }

  private async pollRecv(url: URL): Promise<Response> {
    const s = this.polls.get(url.searchParams.get("sid") ?? "");
    if (!s) return new Response("unknown session", { status: 410 });
    s.lastSeen = Date.now();
    const wait = Math.min(Number(url.searchParams.get("wait") ?? POLL_MAX_WAIT_MS), POLL_MAX_WAIT_MS);
    let frames: Uint8Array[];
    if (s.queue.length > 0 || wait <= 0) {
      frames = this.pollDrain(s);
    } else {
      // A second recv on the same session replaces the first.
      s.waiter?.([]);
      frames = await new Promise<Uint8Array[]>((resolve) => {
        const t = setTimeout(() => {
          if (s.waiter === resolve) s.waiter = null;
          resolve([]);
        }, wait);
        s.waiter = (f) => {
          clearTimeout(t);
          resolve(f);
        };
      });
    }
    s.lastSeen = Date.now();
    const body = records(frames);
    s.meta.bytesOut += body.length;
    return new Response(body, { headers: { "content-type": "application/octet-stream", "cache-control": "no-store" } });
  }

  private pollPush(s: PollSession, frame: Uint8Array) {
    if (s.queuedBytes + frame.length > MAX_POLL_QUEUE_BYTES) return; // drop, like a full UDP buffer
    s.queue.push(frame);
    s.queuedBytes += frame.length;
    if (s.waiter) {
      const w = s.waiter;
      s.waiter = null;
      w(this.pollDrain(s));
    }
  }

  private pollDrain(s: PollSession): Uint8Array[] {
    const out = s.queue;
    s.queue = [];
    s.queuedBytes = 0;
    return out;
  }

  private expirePolls() {
    const now = Date.now();
    for (const [sid, s] of this.polls) {
      if (!s.waiter && now - s.lastSeen > POLL_IDLE_MS) {
        this.polls.delete(sid);
        this.ctx.waitUntil(this.onDisconnect(s.meta, "polling", s));
      }
    }
  }

  // ---------------------------------------------------------------- shared frame handling

  private async handleFrame(
    meta: Meta,
    msg: Uint8Array,
    save: (m: Meta) => void,
    self: WebSocket | PollSession,
  ): Promise<Uint8Array[]> {
    let f: { type: number; payload: Uint8Array };
    try {
      f = parseFrame(msg);
    } catch {
      return [];
    }

    if (meta.phase === "challenge") {
      if (f.type !== FrameType.ClientAuth) return [serverDeniesAuthFrame("expected ClientAuth")];
      let auth;
      try {
        auth = parseClientAuth(f.payload);
      } catch (e) {
        return [serverDeniesAuthFrame(String(e))];
      }
      const bindUrl = meta.version === "iroh-relay-v3" ? meta.relayUrl : null;
      if (!verifyClientAuth(unhex(meta.challenge), auth, bindUrl)) {
        await this.telemetry("relay_auth_failed", { version: meta.version, country: meta.country, asn: meta.asn });
        return [serverDeniesAuthFrame("signature invalid")];
      }
      const id = hex(auth.publicKey);
      const admitted = await this.admit(id);
      if (admitted !== "ok") {
        await this.telemetry("relay_refused", { why: admitted });
        return [
          serverDeniesAuthFrame(
            admitted === "unknown" ? "unknown room: pair the devices again" : "not a member of this room",
          ),
        ];
      }
      // One connection per endpoint id: the newest wins, as on iroh's own relay.
      for (const other of this.connectionsFor(id)) {
        if (other !== self) this.deliverTo(other, statusFrame(Status.SameEndpointIdConnected));
      }
      meta.phase = "ready";
      meta.endpointId = id;
      meta.authedAt = Date.now();
      save(meta);
      const out = [serverConfirmsAuthFrame()];
      if (meta.version !== "iroh-relay-v1") out.push(statusFrame(Status.Healthy));
      return out;
    }

    switch (f.type) {
      case FrameType.ClientToRelayDatagram:
      case FrameType.ClientToRelayDatagramBatch: {
        let routed;
        try {
          routed = toRelayToClient(f.type, f.payload, unhex(meta.endpointId!));
        } catch {
          return [];
        }
        if (!(await this.spend(routed.out.length))) return []; // over today's budget: drop
        const dst = hex(routed.dst);
        for (const target of this.connectionsFor(dst)) this.deliverTo(target, routed.out);
        return [];
      }
      case FrameType.Ping:
        return [pongFrame(f.payload)];
      case FrameType.Pong:
        return [];
      default:
        return [];
    }
  }

  private connectionsFor(endpointId: string): (WebSocket | PollSession)[] {
    const out: (WebSocket | PollSession)[] = [];
    for (const ws of this.ctx.getWebSockets()) {
      const m = ws.deserializeAttachment() as Meta | null;
      if (m?.phase === "ready" && m.endpointId === endpointId) out.push(ws);
    }
    for (const s of this.polls.values()) {
      if (s.meta.phase === "ready" && s.meta.endpointId === endpointId) out.push(s);
    }
    return out;
  }

  private deliverTo(target: WebSocket | PollSession, frame: Uint8Array) {
    if ("sid" in target) this.pollPush(target, frame);
    else this.sendWs(target, frame);
  }

  private async onDisconnect(meta: Meta, transport: Transport, self: WebSocket | PollSession) {
    if (!meta) return;
    if (transport === "websocket") {
      meta = this.flushCounters(self as WebSocket);
      this.counters.delete(self as WebSocket);
    }
    if (meta.endpointId) {
      const stillHere = this.connectionsFor(meta.endpointId).some((c) => c !== self);
      if (!stillHere) {
        const gone = endpointGoneFrame(unhex(meta.endpointId));
        for (const ws of this.ctx.getWebSockets()) {
          const m = ws.deserializeAttachment() as Meta | null;
          if (m?.phase === "ready" && m.endpointId !== meta.endpointId) this.sendWs(ws, gone);
        }
        for (const s of this.polls.values()) {
          if (s !== self && s.meta.phase === "ready" && s.meta.endpointId !== meta.endpointId) this.pollPush(s, gone);
        }
      }
    }
    await this.telemetry("relay_session", {
      transport,
      version: meta.version,
      authed: meta.phase === "ready",
      endpoint: meta.endpointId?.slice(0, 8),
      duration_ms: Date.now() - meta.connectedAt,
      bytes_in: meta.bytesIn,
      bytes_out: meta.bytesOut,
      country: meta.country,
      asn: meta.asn,
    });
  }

  // ---------------------------------------------------------------- relay budget
  //
  // Each room may relay RELAY_DAILY_MB per UTC day. Past that, relayed packets are dropped
  // (the session can still move to a direct path, which costs the operator nothing), and
  // one relay_budget_exceeded event is recorded.

  private async spend(n: number): Promise<boolean> {
    const today = new Date().toISOString().slice(0, 10);
    if (today !== this.day) {
      this.day = today;
      this.dayBytes = (await this.ctx.storage.get<number>(`bytes:${today}`)) ?? 0;
      this.dayUnsaved = 0;
      this.overBudget = false;
    }
    const budget = Number(this.env.RELAY_DAILY_MB ?? DEFAULT_RELAY_DAILY_MB) * 1024 * 1024;
    if (this.dayBytes + n > budget) {
      if (!this.overBudget) {
        this.overBudget = true;
        await this.ctx.storage.put(`bytes:${today}`, this.dayBytes);
        await this.telemetry("relay_budget_exceeded", { budget_mb: Math.round(budget / 1048576) });
      }
      return false;
    }
    this.dayBytes += n;
    this.dayUnsaved += n;
    if (this.dayUnsaved > 256 * 1024) {
      this.dayUnsaved = 0;
      this.ctx.waitUntil(this.ctx.storage.put(`bytes:${today}`, this.dayBytes));
    }
    return true;
  }

  // ---------------------------------------------------------------- membership

  private async members(): Promise<string[]> {
    return ((await this.ctx.storage.get<string[]>("members")) ?? []).map((m) => m.slice(0, 8));
  }

  // A room exists only once a pairing has completed: the pairing mailbox mints it with the
  // two endpoint ids both devices reported (mint, below), and from then on only those two
  // may use its relay or get TURN credentials. Rooms from before minting keep the members
  // they had, take a second one if they have only one, and are then pinned the same way.
  // A room with nobody in it was never paired: it admits no one.

  /** Called by the pairing mailbox when both sides reported the same pairing. */
  async mint(members: string[]): Promise<boolean> {
    if (members.length !== 2 || members.some((m) => !/^[0-9a-f]{64}$/.test(m)) || members[0] === members[1]) return false;
    const cur = (await this.ctx.storage.get<string[]>("members")) ?? [];
    if (cur.length) {
      // Minted already (both mailboxes sides finishing twice is fine; another pair isn't).
      return cur.length === 2 && members.every((m) => cur.includes(m));
    }
    await this.ctx.storage.put({ members, pinned: true });
    await this.touch(true);
    await this.telemetry("room_minted", {});
    return true;
  }

  private async admit(id: string): Promise<"ok" | "unknown" | "refused"> {
    const members = (await this.ctx.storage.get<string[]>("members")) ?? [];
    const pinned = (await this.ctx.storage.get<boolean>("pinned")) ?? false;
    if (!members.length) return "unknown";
    if (members.includes(id)) {
      if (!pinned && members.length >= 2) await this.ctx.storage.put("pinned", true);
      await this.touch();
      return "ok";
    }
    if (pinned || members.length >= 2 || members.length >= MAX_MEMBERS) return "refused";
    members.push(id);
    await this.ctx.storage.put({ members, pinned: true });
    await this.touch(true);
    return "ok";
  }

  /** The room was used now: push its expiry back (written at most once a day). */
  private async touch(force = false) {
    const now = Date.now();
    const seen = (await this.ctx.storage.get<number>("seen")) ?? 0;
    if (!force && now - seen < SEEN_EVERY_MS) return;
    await this.ctx.storage.put("seen", now);
    await this.ctx.storage.setAlarm(now + ROOM_IDLE_MS);
  }

  async alarm() {
    const seen = (await this.ctx.storage.get<number>("seen")) ?? 0;
    if (Date.now() - seen < ROOM_IDLE_MS) {
      await this.ctx.storage.setAlarm(seen + ROOM_IDLE_MS);
      return;
    }
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(1000, "room expired");
      } catch {}
    }
    await this.ctx.storage.deleteAll();
    await this.telemetry("room_expired", {});
  }

  // ---------------------------------------------------------------- ICE servers (STUN/TURN)
  //
  // Only a member of the room gets ICE servers. The request carries the endpoint id, a
  // timestamp and an Ed25519 signature over "hp2p-ice:<room url>:<ts>".

  private async ice(url: URL, request: Request, fwdProto: string | null): Promise<Response> {
    const id = url.searchParams.get("id") ?? "";
    const ts = Number(url.searchParams.get("ts") ?? "0");
    const sig = url.searchParams.get("sig") ?? "";
    const members = (await this.ctx.storage.get<string[]>("members")) ?? [];
    if (!members.includes(id)) return new Response("not a member of this room", { status: 403 });
    if (Math.abs(Date.now() / 1000 - ts) > 120) return new Response("stale request", { status: 403 });
    const roomUrl = canonicalRelayUrl(request.url.replace(/ice(\?.*)?$/, ""), fwdProto);
    let ok = false;
    try {
      ok = ed25519.verify(unhex(sig), utf8(`hp2p-ice:${roomUrl}:${ts}`), unhex(id));
    } catch {}
    if (!ok) return new Response("bad signature", { status: 403 });

    // ICE_SERVERS (JSON) replaces the default STUN list; the local test bench uses it to
    // point at its own STUN/TURN server. Production leaves it unset.
    let iceServers: unknown[] = [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:53"] }];
    if (this.env.ICE_SERVERS) {
      try {
        iceServers = JSON.parse(this.env.ICE_SERVERS);
      } catch {}
    }
    let turn = "none";
    if (this.env.TURN_KEY_ID && this.env.TURN_API_TOKEN) {
      // Cloudflare Realtime TURN: short-lived credentials minted per request.
      const r = await fetch(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${this.env.TURN_KEY_ID}/credentials/generate-ice-servers`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${this.env.TURN_API_TOKEN}`, "content-type": "application/json" },
          body: JSON.stringify({ ttl: 3600 }),
        },
      );
      if (r.ok) {
        const j = (await r.json()) as { iceServers: unknown };
        const got = (Array.isArray(j.iceServers) ? j.iceServers : [j.iceServers]) as any[];
        for (const srv of got) {
          if (!srv || !Array.isArray(srv.urls)) continue;
          // Every Cloudflare TURN transport, so a strict network still gets one: UDP on 3478
          // and 443, TCP on 3478 and 80, TLS on 5349 and 443. Port 53 is left out because
          // browsers block it and, without trickle ICE, it would only hold up gathering.
          if (srv.credential && srv.urls.some((u: unknown) => typeof u === "string" && /^turns?:turn\.cloudflare\.com/.test(u))) {
            srv.urls = [...new Set([...TURN_URLS, ...srv.urls])].filter((u) => !/:53(\?|$)/.test(u));
          } else {
            srv.urls = srv.urls.filter((u: unknown) => typeof u === "string" && !/^turns?:.*:53(\?|$)/.test(u));
          }
          if (srv.urls.length) iceServers.push(srv);
        }
        turn = "cloudflare";
      } else {
        turn = `error-${r.status}`;
      }
    }
    await this.telemetry("ice_servers", { turn });
    return Response.json({ iceServers, turn });
  }

  // ---------------------------------------------------------------- telemetry

  private async telemetry(kind: string, data: Record<string, unknown>) {
    try {
      await telemetry(this.env)?.record(kind, data);
    } catch {}
  }
}

// Length-prefixed records for the polling transport.
export function records(frames: Uint8Array[]): Uint8Array {
  const total = frames.reduce((a, f) => a + 4 + f.length, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  let o = 0;
  for (const f of frames) {
    dv.setUint32(o, f.length);
    out.set(f, o + 4);
    o += 4 + f.length;
  }
  return out;
}

export function unrecords(buf: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let o = 0;
  while (o + 4 <= buf.length) {
    const len = dv.getUint32(o);
    if (o + 4 + len > buf.length) break;
    out.push(buf.slice(o + 4, o + 4 + len));
    o += 4 + len;
  }
  return out;
}

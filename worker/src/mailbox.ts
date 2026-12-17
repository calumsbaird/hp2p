// Mailbox: short-code pairing rendezvous, in the style of Magic Wormhole.
//
// A pairing code looks like "42-orbit-velvet". Only the number (the "nameplate") reaches
// this Worker: it picks the mailbox. The words are the password for a SPAKE2 exchange that
// runs end to end between the two devices through this mailbox, so the Worker can't learn
// the shared key or pose as either side. A wrong guess fails the exchange, and one
// mailbox allows one exchange, so an attacker gets a single online guess per code.
//
// Messages are JSON text frames: {type:"msg", phase, body} is passed to the other side
// (and held until it arrives); {type:"outcome", result} is recorded as telemetry.
//
// A side joins by WebSocket (GET /pair/<n>) or, where a proxy breaks WebSockets, by plain
// HTTPS: POST /pair/<n>/join -> {token}, POST /pair/<n>/send?token= (one message as the
// body) and GET /pair/<n>/recv?token=&wait=ms (a JSON array of messages, held open).
//
// When both sides report a completed pairing with the same room and each other's endpoint
// ids ({type:"outcome", result:"ok", room, me, peer}), the mailbox mints that room for
// those two endpoints (Room.mint) and tells both sides {type:"minted"}. No room exists
// otherwise, so the relay and TURN only ever serve devices that paired.
//
// The same class also serves invites (instances named "inv-<id>"): a lobby the inviting
// device keeps open, where a device that redeems the invite knocks and both are handed a
// fresh pairing mailbox. See the Invite section below and crates/hp2p/src/invite.rs.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./index";
import { telemetry } from "./telemetry";
import { keyGroup, keySocketClosed, keyAlarm } from "./keygroup";

const MAILBOX_TTL_MS = 10 * 60 * 1000;
const MAX_MESSAGES = 16;
const MAX_MESSAGE_BYTES = 8 * 1024;
const POLL_MAX_WAIT_MS = 25_000;
const HEX64 = /^[0-9a-f]{64}$/;
// Invites.
const INVITE_MAX_TTL_S = 30 * 86400;
const KNOCKS_PER_HOUR = 30; // per invite; each knock costs the inviting device a pairing run
const POLL_HOST_ONLINE_MS = 40_000; // a polling inviter counts as online this long after a poll
// A device shows its code the moment the invite exists, a moment before its lobby connects,
// and a quick joiner can knock in between. Until then a fresh invite counts as online: the
// knock waits in `pending` and reaches the lobby when it opens.
const FRESH_INVITE_MS = 15_000;

interface InviteState {
  token: string;
  expires: number;
  knocks: number[]; // times of recent knocks, for the hourly limit
  pending: string[]; // knocks for an inviter that polls, until it next asks
  polled: number; // when the inviter last polled
  created?: number; // absent on invites made before it was kept
}

// One side of the mailbox: a WebSocket, or an HTTPS polling session.
interface Side {
  ws?: WebSocket;
  token?: string;
  queue: string[];
  waiter?: (msgs: string[]) => void;
  send(m: string): void;
  close(reason: string): void;
}

function wsSide(ws: WebSocket): Side {
  return {
    ws,
    queue: [],
    send: (m) => ws.send(m),
    close: (r) => {
      try {
        ws.close(1000, r);
      } catch {}
    },
  };
}

function pollSide(token: string): Side {
  const s: Side = {
    token,
    queue: [],
    send: (m) => {
      s.queue.push(m);
      if (s.waiter) {
        const w = s.waiter;
        s.waiter = undefined;
        w(s.queue.splice(0));
      }
    },
    close: (r) => s.send(JSON.stringify({ type: "closed", reason: r })),
  };
  return s;
}

export class Mailbox extends DurableObject<Env> {
  private sides: Side[] = [];
  private pending: string[][] = [[], []]; // messages waiting for side 0 / side 1
  private claimedAt = 0;
  private outcomes: string[] = [];
  private reported: ({ room: string; me: string; peer: string } | null)[] = [null, null];
  private inviteWaiter: ((msgs: string[]) => void) | null = null;
  private messages = 0;
  private closed = false;

  /** Reserve this nameplate. Returns false if it's in use. */
  async claim(): Promise<boolean> {
    const now = Date.now();
    const claimed = (await this.ctx.storage.get<number>("claimedAt")) ?? 0;
    if (claimed && now - claimed < MAILBOX_TTL_MS) return false;
    this.reset();
    this.claimedAt = now;
    await this.ctx.storage.put("claimedAt", now);
    await this.ctx.storage.setAlarm(now + MAILBOX_TTL_MS);
    await this.telemetry("pairing", { event: "allocated" });
    return true;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/invite/")) return this.invite(url, request);
    if (url.pathname.startsWith("/key/")) {
      return keyGroup(
        { ctx: this.ctx, allocate: () => allocateMailbox(this.env), telemetry: (k, d) => this.telemetry(k, d) },
        url,
        request,
      );
    }
    const action = url.pathname.match(/\/(join|send|recv)$/)?.[1];
    if (action === "send" || action === "recv") {
      const side = this.sides.findIndex((x) => x?.token && x.token === url.searchParams.get("token"));
      if (side < 0) return new Response("unknown token", { status: 410 });
      const s = this.sides[side];
      if (action === "send") {
        this.onMessage(side, await request.text());
        return new Response(null, { status: 204 });
      }
      const wait = Math.min(Number(url.searchParams.get("wait") ?? POLL_MAX_WAIT_MS), POLL_MAX_WAIT_MS);
      let msgs = s.queue.splice(0);
      if (!msgs.length && !this.closed) {
        msgs = await new Promise<string[]>((resolve) => {
          s.waiter = resolve;
          setTimeout(() => {
            if (s.waiter === resolve) {
              s.waiter = undefined;
              resolve(s.queue.splice(0));
            }
          }, wait);
        });
      }
      return Response.json(msgs);
    }

    const isWs = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    if (!isWs && !(action === "join" && request.method === "POST")) {
      return new Response("expected a WebSocket upgrade or POST .../join", { status: 426 });
    }
    const claimed = (await this.ctx.storage.get<number>("claimedAt")) ?? 0;
    if (!claimed || Date.now() - claimed >= MAILBOX_TTL_MS || this.closed) {
      return new Response("no such code, or it expired", { status: 404 });
    }
    if (this.sides.length >= 2) return new Response("code already used", { status: 409 });

    let s: Side;
    let response: Response;
    const side = this.sides.length;
    if (isWs) {
      const { 0: client, 1: server } = new WebSocketPair();
      server.accept();
      s = wsSide(server);
      server.addEventListener("message", (ev) => this.onMessage(side, ev.data));
      server.addEventListener("close", () => this.onClose(side));
      server.addEventListener("error", () => this.onClose(side));
      response = new Response(null, { status: 101, webSocket: client });
    } else {
      const token = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
      s = pollSide(token);
      response = Response.json({ token, side });
    }
    this.sides.push(s);
    s.send(JSON.stringify({ type: "welcome", side, peer_present: this.sides.length === 2 }));
    if (side === 1) {
      this.sides[0].send(JSON.stringify({ type: "peer_joined" }));
      await this.telemetry("pairing", { event: "claimed", transport: isWs ? "websocket" : "polling" });
    }
    for (const m of this.pending[side]) s.send(m);
    this.pending[side] = [];
    return response;
  }

  private onMessage(side: number, data: unknown) {
    if (typeof data !== "string" || data.length > MAX_MESSAGE_BYTES) return;
    if (++this.messages > MAX_MESSAGES) return this.finish("too_many_messages");
    let m: any;
    try {
      m = JSON.parse(data);
    } catch {
      return;
    }
    if (m.type === "msg") {
      const other = 1 - side;
      const out = JSON.stringify({ type: "msg", phase: String(m.phase), body: String(m.body) });
      const o = this.sides[other];
      if (o) o.send(out);
      else this.pending[other].push(out);
    } else if (m.type === "outcome") {
      // "ok" when the device confirmed the other side's key; "bad_code" when SPAKE2 failed.
      this.outcomes.push(String(m.result));
      if (m.result === "ok" && HEX64.test(String(m.me)) && HEX64.test(String(m.peer)) && /^[0-9a-f]{32}$/.test(String(m.room))) {
        this.reported[side] = { room: String(m.room), me: String(m.me), peer: String(m.peer) };
      }
      if (this.outcomes.length === 2 || m.result !== "ok") {
        const result = this.outcomes.every((o) => o === "ok") ? "paired" : "failed";
        this.ctx.waitUntil(
          this.telemetry("pairing", {
            event: result,
            outcomes: this.outcomes,
            duration_ms: Date.now() - this.claimedAt,
          }),
        );
        if (result === "paired") this.ctx.waitUntil(this.mint().then(() => this.finish(result)));
        else if (this.outcomes.length === 2 || result === "failed") this.finish(result);
      }
    }
  }

  // Both sides said they paired: create their room for exactly their two endpoints. The
  // reports must agree (the same room, each one's peer the other's id), which only two
  // devices that finished SPAKE2 together can arrange without guessing.
  private async mint() {
    const [a, b] = this.reported;
    if (!a || !b || a.room !== b.room || a.me !== b.peer || a.peer !== b.me) return;
    let ok = false;
    try {
      ok = await this.env.ROOM.get(this.env.ROOM.idFromName(a.room)).mint([a.me, b.me]);
    } catch {}
    if (!ok) return;
    for (const s of this.sides) s?.send(JSON.stringify({ type: "minted" }));
  }

  private onClose(side: number) {
    if (this.closed) return;
    // The mailbox stays open until the TTL, so a side may reconnect while the other waits.
    if (this.sides[side]) this.sides[side] = undefined as unknown as Side;
    this.sides = this.sides.filter(Boolean);
  }

  private finish(reason: string) {
    this.closed = true;
    for (const s of this.sides) s?.close(reason);
    this.ctx.waitUntil(this.ctx.storage.put("claimedAt", 0));
  }

  async alarm() {
    if (await this.ctx.storage.get<InviteState>("invite")) return this.inviteExpired();
    if (await keyAlarm(this.ctx)) return;
    if (!this.closed && this.outcomes.length < 2) {
      await this.telemetry("pairing", { event: "expired", sides_joined: this.sides.length });
    }
    this.finish("expired");
    await this.ctx.storage.deleteAll();
    this.reset();
  }

  // ---------------------------------------------------------------- invites
  //
  //   POST /invite/allocate {ttl_s}       -> {id, token, expires_at} (index.ts calls create)
  //   GET  /invite/<id>/host?token=       WebSocket: the inviter's lobby (hibernates; a text
  //                                       {"type":"ping"} is answered without waking it)
  //   GET  /invite/<id>/wait?token=&wait= the same over HTTPS: a JSON array of knocks
  //   POST /invite/<id>/knock {kind}      -> {nameplate}: a fresh mailbox for both sides
  //   POST /invite/<id>/revoke?token=     withdraw it
  // The invite's secret never reaches the Worker: only its id (public, in the code) and a
  // token that proves which device made it.

  async create(ttlS: number): Promise<{ token: string; expires: number } | null> {
    const now = Date.now();
    const cur = await this.ctx.storage.get<InviteState>("invite");
    if (cur && cur.expires > now) return null;
    const claimed = (await this.ctx.storage.get<number>("claimedAt")) ?? 0;
    if (claimed && now - claimed < MAILBOX_TTL_MS) return null;
    const ttl = Math.max(60, Math.min(INVITE_MAX_TTL_S, Math.round(ttlS || 86400))) * 1000;
    const token = randomHex(16);
    const st: InviteState = { token, expires: now + ttl, knocks: [], pending: [], polled: 0, created: now };
    await this.ctx.storage.put("invite", st);
    await this.ctx.storage.setAlarm(st.expires);
    await this.telemetry("invite", { event: "created", ttl_h: Math.round(ttl / 3600000) });
    return { token, expires: st.expires };
  }

  private async invite(url: URL, request: Request): Promise<Response> {
    const action = url.pathname.split("/")[3] ?? "";
    const st = await this.ctx.storage.get<InviteState>("invite");
    if (!st || st.expires <= Date.now()) return new Response("no such invite, or it expired", { status: 404 });
    const owner = url.searchParams.get("token") === st.token;

    if (action === "knock" && request.method === "POST") {
      let kind = "words";
      try {
        kind = (await request.json<{ kind?: string }>()).kind === "link" ? "link" : "words";
      } catch {}
      const now = Date.now();
      const online =
        this.ctx.getWebSockets("host").length > 0 ||
        now - st.polled < POLL_HOST_ONLINE_MS ||
        now - (st.created ?? 0) < FRESH_INVITE_MS;
      if (!online) return new Response("the inviting device isn't online", { status: 409 });
      st.knocks = st.knocks.filter((t) => now - t < 3600_000);
      if (st.knocks.length >= KNOCKS_PER_HOUR) {
        return new Response("too many tries on this invite, try again later", { status: 429, headers: { "retry-after": "600" } });
      }
      st.knocks.push(now);
      const nameplate = await allocateMailbox(this.env);
      if (!nameplate) return new Response("no free pairing slot, try again", { status: 503 });
      const knock = JSON.stringify({ type: "knock", nameplate: Number(nameplate), kind });
      const hosts = this.ctx.getWebSockets("host");
      for (const ws of hosts) {
        try {
          ws.send(knock);
        } catch {}
      }
      if (!hosts.length) {
        st.pending.push(knock);
        if (this.inviteWaiter) {
          const w = this.inviteWaiter;
          this.inviteWaiter = null;
          w(st.pending.splice(0));
        }
      }
      await this.ctx.storage.put("invite", st);
      await this.telemetry("invite", { event: "knock", kind });
      return Response.json({ nameplate: Number(nameplate) });
    }

    if (!owner) return new Response("no such invite, or it expired", { status: 404 });

    if (action === "host") {
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return new Response("expected a WebSocket upgrade", { status: 426 });
      }
      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server, ["host"]);
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
      for (const k of st.pending.splice(0)) server.send(k);
      await this.ctx.storage.put("invite", st);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (action === "wait" && request.method === "GET") {
      st.polled = Date.now();
      let msgs = st.pending.splice(0);
      await this.ctx.storage.put("invite", st);
      const wait = Math.min(Number(url.searchParams.get("wait") ?? POLL_MAX_WAIT_MS) || 0, POLL_MAX_WAIT_MS);
      if (!msgs.length && wait > 0) {
        msgs = await new Promise<string[]>((resolve) => {
          this.inviteWaiter?.([]);
          this.inviteWaiter = resolve;
          setTimeout(() => {
            if (this.inviteWaiter === resolve) {
              this.inviteWaiter = null;
              resolve([]);
            }
          }, wait);
        });
        if (msgs.length) {
          const cur = await this.ctx.storage.get<InviteState>("invite");
          if (cur) {
            cur.pending = [];
            cur.polled = Date.now();
            await this.ctx.storage.put("invite", cur);
          }
        } else {
          const cur = await this.ctx.storage.get<InviteState>("invite");
          if (cur) {
            cur.polled = Date.now();
            await this.ctx.storage.put("invite", cur);
          }
        }
      }
      return Response.json(msgs.map((m) => JSON.parse(m)));
    }

    if (action === "revoke" && request.method === "POST") {
      await this.inviteExpired("revoked");
      return new Response(null, { status: 204 });
    }
    return new Response("not found", { status: 404 });
  }

  private async inviteExpired(why = "expired") {
    for (const ws of this.ctx.getWebSockets("host")) {
      try {
        ws.send(JSON.stringify({ type: "gone", why }));
        ws.close(1000, why);
      } catch {}
    }
    this.inviteWaiter?.([]);
    this.inviteWaiter = null;
    await this.ctx.storage.deleteAll();
    await this.ctx.storage.deleteAlarm();
    await this.telemetry("invite", { event: why });
  }

  // The lobby's hibernating sockets: pings are answered by the auto-response, and nothing
  // else is expected from the inviter.
  async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer) {}
  async webSocketClose(ws: WebSocket, code: number) {
    await keySocketClosed(this.ctx, ws);
    try {
      ws.close(code, "bye");
    } catch {}
  }

  private reset() {
    this.sides = [];
    this.reported = [null, null];
    this.pending = [[], []];
    this.outcomes = [];
    this.messages = 0;
    this.closed = false;
  }

  private async telemetry(kind: string, data: Record<string, unknown>) {
    try {
      await telemetry(this.env)?.record(kind, data);
    } catch {}
  }
}

function randomHex(n: number): string {
  return [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Claim a free pairing mailbox; short numbers first. Null when none is free. */
export async function allocateMailbox(env: Env): Promise<string | null> {
  for (let attempt = 0; attempt < 24; attempt++) {
    const max = attempt < 8 ? 100 : attempt < 16 ? 1000 : 100000;
    const n = 1 + Math.floor(Math.random() * (max - 1));
    const mb = env.MAILBOX.get(env.MAILBOX.idFromName(`np-${n}`));
    if (await mb.claim()) return String(n);
  }
  return null;
}

/** Create an invite under a free id; four digits first. Null when none is free. */
export async function allocateInvite(env: Env, ttlS: number): Promise<{ id: string; token: string; expires: number } | null> {
  for (let attempt = 0; attempt < 24; attempt++) {
    const [lo, hi] = attempt < 8 ? [1000, 10000] : attempt < 16 ? [10000, 1000000] : [1000000, 100000000];
    const n = lo + Math.floor(Math.random() * (hi - lo));
    const inv = env.MAILBOX.get(env.MAILBOX.idFromName(`inv-${n}`));
    const got = await inv.create(ttlS);
    if (got) return { id: String(n), ...got };
  }
  return null;
}

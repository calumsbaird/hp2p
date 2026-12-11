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

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./index";

const MAILBOX_TTL_MS = 10 * 60 * 1000;
const MAX_MESSAGES = 16;
const MAX_MESSAGE_BYTES = 8 * 1024;
const POLL_MAX_WAIT_MS = 25_000;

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
      if (this.outcomes.length === 2 || m.result !== "ok") {
        const result = this.outcomes.every((o) => o === "ok") ? "paired" : "failed";
        this.ctx.waitUntil(
          this.telemetry("pairing", {
            event: result,
            outcomes: this.outcomes,
            duration_ms: Date.now() - this.claimedAt,
          }),
        );
        if (this.outcomes.length === 2 || result === "failed") this.finish(result);
      }
    }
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
    if (!this.closed && this.outcomes.length < 2) {
      await this.telemetry("pairing", { event: "expired", sides_joined: this.sides.length });
    }
    this.finish("expired");
    await this.ctx.storage.deleteAll();
    this.reset();
  }

  private reset() {
    this.sides = [];
    this.pending = [[], []];
    this.outcomes = [];
    this.messages = 0;
    this.closed = false;
  }

  private async telemetry(kind: string, data: Record<string, unknown>) {
    try {
      await this.env.TELEMETRY.get(this.env.TELEMETRY.idFromName("global")).record(kind, data);
    } catch {}
  }
}

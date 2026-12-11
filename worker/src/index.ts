// HP2P connection manager Worker: pairing, an iroh relay per room, ICE servers, telemetry.
// It also serves the demo page (public/) as static assets.
//
// Routes:
//   POST /pair/allocate              -> {nameplate}: reserve a pairing mailbox
//   GET  /pair/<nameplate>           WebSocket: pairing mailbox (SPAKE2 runs end to end)
//   POST /pair/<n>/join, POST /pair/<n>/send, GET /pair/<n>/recv: the same over HTTPS polling
//   GET  /p/<room>/relay             WebSocket: iroh relay (iroh-relay v1-v3) for a room
//   GET  /p/<room>/ping              relay probe (iroh's net report measures latency here)
//   POST /p/<room>/poll/open|send    HTTPS long-polling variant of the relay
//   GET  /p/<room>/poll/recv
//   GET  /p/<room>/ice?id&ts&sig     STUN/TURN servers for room members
//   POST /p/<room>/report            a client's connection report (telemetry)
//   POST /errors                     a client's error report (telemetry, see errors.ts)
//   GET  /admin/telemetry            summary + recent events (Bearer ADMIN_TOKEN)
//   GET  /admin/errors?hours&code    errors grouped by code, with recent ones (Bearer ADMIN_TOKEN)
//   GET  /health                     health check
//   anything else                    static assets: the demo page (/), telemetry view (/admin)

export { Room } from "./room";
export { Mailbox } from "./mailbox";
export { Telemetry } from "./telemetry";
import { limited } from "./limits";
import { clientError, workerError } from "./errors";
import type { Room } from "./room";
import type { Mailbox } from "./mailbox";
import type { Telemetry } from "./telemetry";

export interface Env {
  ROOM: DurableObjectNamespace<Room>;
  MAILBOX: DurableObjectNamespace<Mailbox>;
  TELEMETRY: DurableObjectNamespace<Telemetry>;
  ADMIN_TOKEN?: string;
  TURN_KEY_ID?: string;
  TURN_API_TOKEN?: string;
  ICE_SERVERS?: string; // JSON array of RTCIceServer; dev/test override of the STUN list
  RELAY_DAILY_MB?: string; // relay bytes a room may carry per UTC day (default 1024)
  ASSETS?: Fetcher; // the demo page
  RL_PAIR?: unknown;
  RL_MAILBOX?: unknown;
  RL_RELAY?: unknown;
  RL_REPORT?: unknown;
  RL_ICE?: unknown;
}

const ROOM_RE = /^\/p\/([A-Za-z0-9_-]{16,64})\/(.*)$/;
const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, x-iroh-relay-version",
  "access-control-max-age": "86400",
};

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    let res: Response;
    try {
      res = await route(request, env);
    } catch (e) {
      ctx.waitUntil(workerError(env, request, e));
      res = new Response("internal error", { status: 500 });
    }
    if (res.status === 101) return res;
    const h = new Headers(res.headers);
    for (const [k, v] of Object.entries(CORS)) h.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },
} satisfies ExportedHandler<Env>;

async function route(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/health") return new Response("hp2p connection manager: ok\n");

  if (path === "/pair/allocate" && request.method === "POST") {
    const no = await limited(env, "pair", request);
    if (no) return no;
    // Short numbers first, longer ones if the short range is busy.
    for (let attempt = 0; attempt < 24; attempt++) {
      const max = attempt < 8 ? 100 : attempt < 16 ? 1000 : 100000;
      const n = 1 + Math.floor(Math.random() * (max - 1));
      const mb = env.MAILBOX.get(env.MAILBOX.idFromName(`np-${n}`));
      if (await mb.claim()) return Response.json({ nameplate: String(n) });
    }
    return new Response("no free pairing slot, try again", { status: 503 });
  }

  const pair = path.match(/^\/pair\/(\d{1,6})(\/(join|send|recv))?$/);
  if (pair) {
    const no = await limited(env, "mailbox", request);
    if (no) return no;
    return env.MAILBOX.get(env.MAILBOX.idFromName(`np-${pair[1]}`)).fetch(request);
  }

  const room = path.match(ROOM_RE);
  if (room) {
    const [, roomId, sub] = room;
    if (sub === "ping" || sub === "ping/") return new Response(null, { status: 200 });
    const kind =
      sub === "report" ? "report" : sub === "ice" ? "ice" : sub === "relay" || sub === "poll/open" ? "relay" : null;
    if (kind) {
      const no = await limited(env, kind, request);
      if (no) return no;
    }
    if (sub === "report" && request.method === "POST") return report(request, env);
    return env.ROOM.get(env.ROOM.idFromName(roomId)).fetch(request);
  }

  if (path === "/errors" && request.method === "POST") {
    const no = await limited(env, "report", request);
    if (no) return no;
    return clientError(request, env);
  }

  if (path.startsWith("/admin/")) {
    const denied = adminDenied(request, env, url);
    if (denied) return denied;
  }

  if (path === "/admin/errors") {
    const t = env.TELEMETRY.get(env.TELEMETRY.idFromName("global"));
    const hours = Number(url.searchParams.get("hours") ?? "24");
    return Response.json(
      await t.errors(Date.now() - hours * 3600_000, url.searchParams.get("code") ?? undefined, Number(url.searchParams.get("recent") ?? "50")),
    );
  }

  if (path === "/admin/telemetry") {
    const t = env.TELEMETRY.get(env.TELEMETRY.idFromName("global"));
    const hours = Number(url.searchParams.get("hours") ?? "24");
    return Response.json({
      summary: await t.summary(Date.now() - hours * 3600_000),
      recent: await t.recent(Number(url.searchParams.get("recent") ?? "50")),
    });
  }

  if (env.ASSETS) return env.ASSETS.fetch(request);
  return new Response("not found", { status: 404 });
}

// The admin routes need ADMIN_TOKEN (a secret). With no token set they are closed, and the
// development token only works on localhost.
function adminDenied(request: Request, env: Env, url: URL): Response | null {
  const token = env.ADMIN_TOKEN ?? "";
  if (!token) return new Response("admin token not set (wrangler secret put ADMIN_TOKEN)", { status: 503 });
  const local = url.hostname === "127.0.0.1" || url.hostname === "localhost";
  if (token === "dev-only-token" && !local) return new Response("the development admin token only works locally", { status: 403 });
  const got = request.headers.get("authorization") ?? "";
  const want = `Bearer ${token}`;
  let diff = got.length ^ want.length;
  for (let i = 0; i < Math.min(got.length, want.length); i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0 ? null : new Response("unauthorized", { status: 401 });
}

// A connection report from a client: which routes it tried and what happened. Only the
// known fields are kept, with bounded sizes, so a client can't store arbitrary data here.
async function report(request: Request, env: Env): Promise<Response> {
  const text = await request.text();
  if (text.length > 8192) return new Response("report too large", { status: 413 });
  let r: any;
  try {
    r = JSON.parse(text);
  } catch {
    return new Response("bad json", { status: 400 });
  }
  const str = (v: unknown, n = 40) => (typeof v === "string" ? v.slice(0, n) : undefined);
  const num = (v: unknown) => (typeof v === "number" && isFinite(v) ? Math.round(v) : undefined);
  const states = new Set(["ok", "selected", "blocked", "failed", "skipped", "pending", "unknown"]);
  const clean = {
    pairing: str(r.pairing, 8), // "b2b" | "b2w" | "w2w"
    side: str(r.side, 8), // "binary" | "browser"
    role: str(r.role, 8), // "host" | "join"
    started_on: str(r.started_on),
    selected: str(r.selected),
    first_byte_ms: num(r.first_byte_ms),
    upgrade_ms: num(r.upgrade_ms),
    key_exchange: str(r.key_exchange, 24), // e.g. "X25519MLKEM768" (post-quantum hybrid) or "X25519"
    routes: Array.isArray(r.routes)
      ? r.routes.slice(0, 24).map((x: any) => ({
          route: str(x?.route),
          state: states.has(x?.state) ? x.state : "unknown",
          reason: str(x?.reason, 80),
          rtt_ms: num(x?.rtt_ms),
        }))
      : [],
    country: (request as any).cf?.country,
    asn: (request as any).cf?.asn,
  };
  await env.TELEMETRY.get(env.TELEMETRY.idFromName("global")).record("connection_report", clean);
  return new Response(null, { status: 204 });
}

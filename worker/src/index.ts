// HP2P connection manager Worker: pairing, an iroh relay per room, ICE servers, and the
// demo page (public/) as static assets.
//
// Telemetry is optional and off unless the deployment binds TELEMETRY (see telemetry.ts and
// the README). Without it, connection and error reports are accepted and dropped, and nothing
// is stored. This Worker has no pages or endpoints for reading telemetry: a separate Worker
// (an ops dashboard) binds the Telemetry Durable Object by script name and calls its methods.
//
// Routes:
//   GET  /pair/<nameplate>           WebSocket: a pairing mailbox a knock handed out (SPAKE2
//                                    runs end to end)
//   POST /pair/<n>/join, POST /pair/<n>/send, GET /pair/<n>/recv: the same over HTTPS polling
//   POST /invite/allocate {ttl_s}    -> {id, token, expires_at}: an invite (mailbox.ts)
//   GET  /invite/<id>/host, /wait    the inviting device's lobby (WebSocket, or polling)
//   POST /invite/<id>/knock          -> {nameplate}: redeem it; POST /invite/<id>/revoke
//   GET  /key/config                 -> {rp_id}: the WebAuthn relying party for security keys
//   GET  /key/<group>/host, /wait, /devices; POST /key/<group>/knock, /forget: the devices
//                                    enrolled with one security key (keygroup.ts)
//   GET  /p/<room>/relay             WebSocket: iroh relay (iroh-relay v1-v3) for a room
//   GET  /p/<room>/ping              relay probe (iroh's net report measures latency here)
//   POST /p/<room>/poll/open|send    HTTPS long-polling variant of the relay
//   GET  /p/<room>/poll/recv
//   GET  /p/<room>/ice?id&ts&sig     STUN/TURN servers for room members
//   POST /p/<room>/report            a client's connection report (kept only with TELEMETRY)
//   POST /errors                     a client's error report (kept only with TELEMETRY; errors.ts)
//   GET  /whoami                     {ip}: the caller's own public address, for an installed
//                                    app's hole-punching candidate (not logged or stored)
//   GET  /health                     health check
//   anything else                    static assets: the demo page (/)

export { Room } from "./room";
export { Mailbox } from "./mailbox";
import { allocateInvite } from "./mailbox";
import { KEY_GROUP, tokenMatches } from "./keygroup";
export { Telemetry } from "./telemetry";
export type { TelemetryReader } from "./telemetry";
import { telemetry } from "./telemetry";
import { limited } from "./limits";
import { clientError, workerError, scrub } from "./errors";
import type { Room } from "./room";
import type { Mailbox } from "./mailbox";
import type { Telemetry } from "./telemetry";

export interface Env {
  ROOM: DurableObjectNamespace<Room>;
  MAILBOX: DurableObjectNamespace<Mailbox>;
  TELEMETRY?: DurableObjectNamespace<Telemetry>; // optional: bind it to keep telemetry
  TURN_KEY_ID?: string;
  TURN_API_TOKEN?: string;
  KEY_RP_ID?: string; // WebAuthn relying party for security keys; default: the request's host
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

  // An installed app asks what public address its requests come from, and offers it to the
  // paired app as a direct-path candidate (with its own UDP port). The address goes back to
  // the caller only: it isn't logged, stored or put in telemetry.
  if (path === "/whoami" && request.method === "GET") {
    const no = await limited(env, "ice", request);
    if (no) return no;
    return Response.json({ ip: request.headers.get("cf-connecting-ip") ?? null }, { headers: { "cache-control": "no-store" } });
  }

  if (path === "/invite/allocate" && request.method === "POST") {
    const no = await limited(env, "pair", request);
    if (no) return no;
    let ttl = 86400;
    try {
      ttl = Number((await request.json<{ ttl_s?: number }>()).ttl_s) || ttl;
    } catch {}
    const inv = await allocateInvite(env, ttl);
    if (!inv) return new Response("no free invite slot, try again", { status: 503 });
    return Response.json({ id: inv.id, token: inv.token, expires_at: Math.floor(inv.expires / 1000) });
  }

  const invite = path.match(/^\/invite\/(\d{4,8})\/(host|wait|knock|revoke)$/);
  if (invite) {
    // Knocks are capped per invite too (mailbox.ts), which is what limits guessing.
    const no = await limited(env, "mailbox", request);
    if (no) return no;
    return toObject(env.MAILBOX, `inv-${invite[1]}`, request);
  }

  if (path === "/key/config" && request.method === "GET") {
    return Response.json({ rp_id: env.KEY_RP_ID || url.hostname }, { headers: { "cache-control": "max-age=300" } });
  }

  const key = path.match(KEY_GROUP);
  if (key) {
    const no = await limited(env, "mailbox", request);
    if (no) return no;
    if (!(await tokenMatches(key[1], url.searchParams.get("token")))) {
      return new Response("this token isn't for that group", { status: 403 });
    }
    return toObject(env.MAILBOX, `key-${key[1]}`, request);
  }

  const pair = path.match(/^\/pair\/(\d{1,6})(\/(join|send|recv))?$/);
  if (pair) {
    const no = await limited(env, "mailbox", request);
    if (no) return no;
    return toObject(env.MAILBOX, `np-${pair[1]}`, request);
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
    return toObject(env.ROOM, roomId, request);
  }

  if (path === "/errors" && request.method === "POST") {
    if (!telemetry(env)) return new Response(null, { status: 204 });
    const no = await limited(env, "report", request);
    if (no) return no;
    return clientError(request, env);
  }

  if (env.ASSETS) return env.ASSETS.fetch(request);
  return new Response("not found", { status: 404 });
}

// A Durable Object restarts when a new version deploys or the runtime moves it, and a request
// it held (a long poll above all) fails with a retryable error. That's routine, not a bug: a
// GET (no body, so safe to send again) is retried once on a fresh stub, and otherwise the
// caller gets a 503 to retry, which every client does with backoff.
async function toObject(ns: DurableObjectNamespace, name: string, request: Request): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await ns.get(ns.idFromName(name)).fetch(request);
    } catch (e) {
      const x = (e ?? {}) as { retryable?: unknown; overloaded?: unknown; message?: unknown };
      const overloaded = x.overloaded === true;
      const restarted = x.retryable === true || /reset because its code was updated|no longer active/i.test(String(x.message));
      if (!restarted && !overloaded) throw e;
      if (request.method === "GET" && !overloaded && attempt === 0) continue;
      console.warn(JSON.stringify({ hp2p_warn: overloaded ? "object.overloaded" : "object.restarted", route: new URL(request.url).pathname.split("/")[1], message: String(x.message) }));
      return new Response("the server is restarting, try again", { status: 503, headers: { "retry-after": "1" } });
    }
  }
}

// A connection report from a client: which routes it tried and what happened. Only the
// known fields are kept, with bounded sizes, so a client can't store arbitrary data here.
async function report(request: Request, env: Env): Promise<Response> {
  if (!telemetry(env)) return new Response(null, { status: 204 });
  const text = await request.text();
  if (text.length > 16384) return new Response("report too large", { status: 413 });
  let r: any;
  try {
    r = JSON.parse(text);
  } catch {
    return new Response("bad json", { status: 400 });
  }
  const str = (v: unknown, n = 40) => (typeof v === "string" ? v.slice(0, n) : undefined);
  const num = (v: unknown) => (typeof v === "number" && isFinite(v) ? Math.round(v) : undefined);
  const word = (v: unknown, n: number) =>
    typeof v === "string" && v ? v.slice(0, n).replace(/[^A-Za-z0-9._:-]/g, "_") : undefined;
  const states = new Set(["ok", "selected", "blocked", "failed", "skipped", "pending", "unknown"]);
  const conn = new Set(["relay", "upgrading", "direct", "turn", "relay-only", "closed"]);
  const outcomes = new Set(["connected", "failed", "abandoned"]);
  const clean = {
    // A random id per run, the same one the client puts on its /errors reports, so an
    // ops page can show one session's reports and errors together. Optional.
    session: word(r.session, 16),
    pairing: str(r.pairing, 8), // "b2b" | "b2w" | "w2w"
    side: str(r.side, 8), // "binary" | "browser"
    role: str(r.role, 8), // "host" | "join"
    version: word(r.version, 24),
    platform: word(r.platform, 32),
    // "connected", "failed" or "abandoned", and a short cause code when it didn't connect.
    outcome: outcomes.has(r.outcome) ? r.outcome : undefined,
    failure: word(r.failure, 32),
    // True on the last report of a run; a client may report more than once.
    final: typeof r.final === "boolean" ? r.final : undefined,
    started_on: str(r.started_on),
    selected: str(r.selected),
    first_byte_ms: num(r.first_byte_ms),
    upgrade_ms: num(r.upgrade_ms),
    bytes_sent: num(r.bytes_sent),
    bytes_recv: num(r.bytes_recv),
    key_exchange: str(r.key_exchange, 24), // e.g. "X25519MLKEM768" (post-quantum hybrid) or "X25519"
    routes: Array.isArray(r.routes)
      ? r.routes.slice(0, 24).map((x: any) => ({
          route: str(x?.route),
          state: states.has(x?.state) ? x.state : "unknown",
          reason: str(x?.reason, 80),
          rtt_ms: num(x?.rtt_ms),
          at_ms: num(x?.at_ms),
        }))
      : [],
    // The connection state machine: where it ended up and how it got there.
    state: conn.has(r.state) ? r.state : undefined,
    history: Array.isArray(r.history)
      ? r.history.slice(-24).map((x: any) => ({
          state: conn.has(x?.state) ? x.state : "unknown",
          at_ms: num(x?.at_ms),
          why: typeof x?.why === "string" ? scrub(x.why, 80) : undefined,
        }))
      : [],
    webrtc_attempts: num(r.webrtc_attempts),
    // Candidate kinds each side gathered ("host/udp", "host-mdns/udp", "srflx/udp", "relay/udp").
    ice:
      r.ice && typeof r.ice === "object"
        ? {
            turn: str(r.ice.turn, 16),
            local: Array.isArray(r.ice.local) ? r.ice.local.slice(0, 12).map((x: unknown) => str(x, 24)) : [],
            remote: Array.isArray(r.ice.remote) ? r.ice.remote.slice(0, 12).map((x: unknown) => str(x, 24)) : [],
          }
        : undefined,
    // ICE candidate pairs (kinds only, no addresses) with the connectivity checks each way,
    // and a one-line verdict on which way direct checks are lost.
    pairs: Array.isArray(r.pairs)
      ? r.pairs.slice(0, 16).map((x: any) => ({
          local: str(x?.local, 24),
          remote: str(x?.remote, 24),
          state: word(x?.state, 16),
          nominated: x?.nominated === true,
          sent: num(x?.sent),
          answered: num(x?.answered),
          received: num(x?.received),
          replied: num(x?.replied),
          rtt_ms: num(x?.rtt_ms),
        }))
      : [],
    direct_verdict: typeof r.direct_verdict === "string" ? scrub(r.direct_verdict, 120) : undefined,
    direct_notes: Array.isArray(r.direct_notes)
      ? r.direct_notes.slice(0, 4).filter((x: unknown) => typeof x === "string").map((x: string) => scrub(x, 140))
      : [],
    direct_probes: num(r.direct_probes),
    // How TURN was reached when it carries the session: "udp", "tcp", "tls" or "other side".
    turn_transport: ["udp", "tcp", "tls", "other side"].includes(r.turn_transport) ? r.turn_transport : undefined,
    // The device the report came from, from its User-Agent: OS, browser and phone or desktop.
    device: device(request.headers.get("user-agent") ?? "", str(r.side, 8)),
    country: (request as any).cf?.country,
    asn: (request as any).cf?.asn,
  };
  // One line in Workers Logs per report, so a test can be read there too. Metadata only:
  // route names, states, timings and candidate kinds, never addresses or keys.
  console.log(
    JSON.stringify({
      hp2p_report: {
        side: clean.side,
        role: clean.role,
        pairing: clean.pairing,
        state: clean.state,
        selected: clean.selected,
        upgrade_ms: clean.upgrade_ms,
        webrtc_attempts: clean.webrtc_attempts,
        routes: clean.routes.map((x: any) => `${x.route}:${x.state}${x.reason ? ` (${x.reason})` : ""}`),
        steps: clean.history.map((x: any) => `${x.state}@${x.at_ms}`),
        ice: clean.ice,
        direct: clean.direct_verdict,
        direct_notes: clean.direct_notes,
        direct_probes: clean.direct_probes,
        turn_transport: clean.turn_transport,
        pairs: clean.pairs.map(
          (x: any) =>
            `${x.local}>${x.remote} ${x.state}${x.nominated ? "*" : ""} sent ${x.sent ?? 0}/answered ${x.answered ?? 0} received ${x.received ?? 0}/replied ${x.replied ?? 0}`,
        ),
      },
    }),
  );
  await telemetry(env)?.record("connection_report", clean);
  return new Response(null, { status: 204 });
}

// The kind of device a report came from, read from its User-Agent: OS family, browser family
// and phone, tablet or desktop. Coarse on purpose; the User-Agent itself is not kept.
export function device(ua: string, side?: string): { os: string; browser: string; class: string } {
  const os = /iPhone|iPad|iPod/.test(ua) ? "iOS"
    : /Android/.test(ua) ? "Android"
    : /CrOS/.test(ua) ? "ChromeOS"
    : /Mac OS X|Macintosh/.test(ua) ? "macOS"
    : /Windows/.test(ua) ? "Windows"
    : /Linux/.test(ua) ? "Linux"
    : side === "binary" ? "native" : "other";
  const browser = side === "binary" || !/Mozilla\//.test(ua) ? "none"
    : /Edg\//.test(ua) ? "Edge"
    : /Firefox\/|FxiOS/.test(ua) ? "Firefox"
    : /CriOS|Chrome\//.test(ua) ? "Chrome"
    : /Safari\//.test(ua) ? "Safari"
    : "other";
  const cls = /iPad|Tablet/.test(ua) || (/Android/.test(ua) && !/Mobile/.test(ua)) ? "tablet"
    : /Mobi|iPhone|iPod/.test(ua) ? "phone"
    : "desktop";
  return { os, browser, class: cls };
}

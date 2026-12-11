// Error reports from clients (the hp2p daemon and CLI, hp2p-node, the browser library and
// the demo page), and exceptions in the Worker itself. When the deployment binds TELEMETRY
// they are kept there, and Telemetry.errors() lists them by code for an ops dashboard, so the
// operator can see what broke and reproduce it. Without TELEMETRY nothing is kept.
//
// Kept: error code, component, version, platform, ladder stage, a random run id, a short
// message, the last few log lines, country and network (ASN). Before storing, anything that
// looks like an IP address, a pairing code, a key or a URL query is replaced, and lengths are
// capped. Never kept: IP addresses, contents, keys, codes.

import type { Env } from "./index";
import { telemetry } from "./telemetry";

const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g;
const IPV6 = /\[?\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b(?:%\w+)?\]?(?::\d{1,5})?/gi;
const CODE = /\b\d{1,6}-[a-z]{2,12}-[a-z]{2,12}\b/g;
const LONG_HEX = /\b[0-9a-f]{17,}\b/gi;
const B64ISH = /\b[A-Za-z0-9+/_-]{32,}={0,2}/g;
const QUERY = /(\bhttps?:\/\/[^\s?#"']+)[?#][^\s"']*/gi;
const EMAIL = /\b[^\s@"'<>]+@[^\s@"'<>]+\.[a-z]{2,}\b/gi;

/** Strip what must not be stored. Exported for tests. */
export function scrub(s: string, max: number): string {
  return s
    .slice(0, max * 2)
    .replace(QUERY, "$1?…")
    .replace(EMAIL, "<email>")
    .replace(IPV4, "<ip>")
    .replace(IPV6, (m) => (m.split(":").length >= 3 && /[0-9a-f]/i.test(m) ? "<ip>" : m))
    .replace(CODE, "<code>")
    .replace(LONG_HEX, (m) => m.slice(0, 8) + "…")
    .replace(B64ISH, "<secret>")
    .slice(0, max);
}

const word = (v: unknown, n: number) =>
  typeof v === "string" ? v.slice(0, n).replace(/[^A-Za-z0-9._:-]/g, "_") : undefined;

/** POST /errors from a client. */
export async function clientError(request: Request, env: Env): Promise<Response> {
  const text = await request.text();
  if (text.length > 16384) return new Response("report too large", { status: 413 });
  let r: any;
  try {
    r = JSON.parse(text);
  } catch {
    return new Response("bad json", { status: 400 });
  }
  const code = word(r.code, 48);
  if (!code) return new Response("missing code", { status: 400 });
  const clean = {
    code,
    component: word(r.component, 16),
    version: word(r.version, 24),
    platform: word(r.platform, 32),
    stage: word(r.stage, 16),
    session: word(r.session, 16),
    message: typeof r.message === "string" ? scrub(r.message, 400) : undefined,
    log: Array.isArray(r.log)
      ? r.log.slice(-30).filter((l: unknown) => typeof l === "string").map((l: string) => scrub(l, 200))
      : [],
    country: (request as any).cf?.country,
    asn: (request as any).cf?.asn,
  };
  await telemetry(env)?.record("client_error", clean);
  return new Response(null, { status: 204 });
}

/** An exception in the Worker: log it (Workers Logs keeps it) and keep it in Telemetry. */
export async function workerError(env: Env, request: Request, e: unknown): Promise<void> {
  const err = e instanceof Error ? e : new Error(String(e));
  const path = new URL(request.url).pathname.replace(/^\/p\/[^/]+/, "/p/<room>").replace(/^\/pair\/\d+/, "/pair/<n>");
  console.error(JSON.stringify({ hp2p_error: "worker.exception", path, message: err.message, stack: err.stack }));
  try {
    await telemetry(env)?.record("client_error", {
      code: "worker.exception",
      component: "worker",
      stage: path.split("/")[1] || "root",
      message: scrub(`${request.method} ${path}: ${err.message}`, 400),
      log: (err.stack ?? "").split("\n").slice(0, 12).map((l) => scrub(l.trim(), 200)),
    });
  } catch {
    // Telemetry itself failing must not hide the original error.
  }
}

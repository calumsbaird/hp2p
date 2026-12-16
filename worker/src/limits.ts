// Rate limits. Every route that creates state or carries traffic is limited per client IP
// (Cloudflare's rate limiting binding), and each room has a daily relay byte budget (see
// room.ts). The numbers are the deployment's: wrangler.jsonc has defaults for your own
// devices, and a shared public instance sets tighter ones in its own config.
//
// The binding counts per Cloudflare location and is eventually consistent: it stops abuse,
// it is not exact accounting. Missing bindings (e.g. a self-hosted runtime) mean no limit.

import type { Env } from "./index";
import { telemetry } from "./telemetry";

export type LimitKind = "pair" | "mailbox" | "relay" | "report" | "ice";

interface RateLimiter {
  limit(o: { key: string }): Promise<{ success: boolean }>;
}

const BINDING: Record<LimitKind, keyof Env> = {
  pair: "RL_PAIR", // allocating a pairing code
  mailbox: "RL_MAILBOX", // pairing mailbox requests (WebSocket opens and polls)
  relay: "RL_RELAY", // relay connections and HTTPS polling requests
  report: "RL_REPORT", // connection reports
  ice: "RL_ICE", // STUN/TURN credential requests
};

export function clientKey(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "local";
}

/** Returns a 429 response when the client is over its limit, otherwise null. */
export async function limited(env: Env, kind: LimitKind, request: Request): Promise<Response | null> {
  const rl = env[BINDING[kind]] as unknown as RateLimiter | undefined;
  if (!rl || typeof rl.limit !== "function") return null;
  const { success } = await rl.limit({ key: `${kind}:${clientKey(request)}` });
  if (success) return null;
  try {
    const cf = (request as any).cf ?? {};
    await telemetry(env)?.record("rate_limited", {
      kind,
      country: cf.country,
      asn: cf.asn,
    });
  } catch {}
  return new Response(`rate limited (${kind}), try again in a minute`, {
    status: 429,
    headers: { "retry-after": "60" },
  });
}

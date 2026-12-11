// Telemetry: server-side record of how connections were made, and error reports. Metadata
// only. Optional: it is kept only when the deployment binds the TELEMETRY Durable Object.
//
// Recorded: relay sessions (transport, protocol version, duration, bytes, country, ASN),
// pairing outcomes, ICE server hand-outs, and each client's connection report (which
// routes it tried, which worked, which were blocked and why, which one it settled on, and
// how long the upgrade took), rate limit hits, rooms over their relay budget, and error
// reports from clients and the Worker (errors.ts scrubs them first). Never recorded: IP
// addresses, packet contents, pairing codes, keys. Endpoint ids are cut to 8 hex characters.
// Connection reports may carry a run id (session), its connection state machine (state, history) and an
// outcome; sessions() and session() return them for a per-session view.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./index";

const KEEP_DAYS = 30;

/** Name of the one Telemetry object. A reader uses idFromName(TELEMETRY_INSTANCE). */
export const TELEMETRY_INSTANCE = "global";

/** The Telemetry Durable Object, or undefined when this deployment doesn't keep telemetry. */
export function telemetry(env: Env) {
  return env.TELEMETRY?.get(env.TELEMETRY.idFromName(TELEMETRY_INSTANCE));
}

/**
 * What a separate dashboard Worker can call, over Durable Object RPC, after binding this
 * class by script name (see the README). All times are milliseconds since the epoch.
 */
export interface TelemetryReader {
  /** Counts since `sinceMs`: pairing, relay, sessions (routes, timings, key exchange), rate limits, errors by code. */
  summary(sinceMs: number): Promise<unknown>;
  /** The newest `limit` events of every kind, newest first. */
  recent(limit: number): Promise<unknown[]>;
  /** Error reports since `sinceMs`, grouped by code, plus up to `limit` recent ones (optionally one code) with their log lines. */
  errors(sinceMs: number, code: string | undefined, limit: number): Promise<unknown>;
  /** Connection reports since `sinceMs`, newest first, up to `limit` (at most 5000), each as stored plus `at`. */
  sessions(sinceMs: number, limit: number): Promise<unknown[]>;
  /** Everything kept for one run id: its connection reports and error reports, oldest first. */
  session(id: string): Promise<{ reports: unknown[]; errors: unknown[] }>;
}

export class Telemetry extends DurableObject<Env> implements TelemetryReader {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS events (ts INTEGER NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL)",
    );
    ctx.storage.sql.exec("CREATE INDEX IF NOT EXISTS events_kind_ts ON events(kind, ts)");
  }

  async record(kind: string, data: Record<string, unknown>): Promise<void> {
    const json = JSON.stringify(data);
    if (json.length > 16 * 1024) return;
    this.ctx.storage.sql.exec("INSERT INTO events (ts, kind, data) VALUES (?, ?, ?)", Date.now(), kind, json);
    if (Math.random() < 0.01) {
      this.ctx.storage.sql.exec("DELETE FROM events WHERE ts < ?", Date.now() - KEEP_DAYS * 86400_000);
    }
  }

  async summary(sinceMs: number): Promise<unknown> {
    const rows = this.ctx.storage.sql
      .exec<{ ts: number; kind: string; data: string }>(
        "SELECT ts, kind, data FROM events WHERE ts >= ? ORDER BY ts",
        sinceMs,
      )
      .toArray();
    const byKind: Record<string, number> = {};
    const relay = { sessions: 0, websocket: 0, polling: 0, bytes_in: 0, bytes_out: 0, auth_failed: 0 };
    const pairing: Record<string, number> = {};
    const selected: Record<string, number> = {};
    const startedOn: Record<string, number> = {};
    const blocked: Record<string, Record<string, number>> = {};
    const rateLimited: Record<string, number> = {};
    const errors: Record<string, number> = {};
    const keyExchange: Record<string, number> = {};
    const upgradeMs: number[] = [];
    const firstByteMs: number[] = [];
    for (const r of rows) {
      byKind[r.kind] = (byKind[r.kind] ?? 0) + 1;
      const d = JSON.parse(r.data);
      if (r.kind === "relay_session") {
        relay.sessions++;
        relay[d.transport as "websocket" | "polling"]++;
        relay.bytes_in += d.bytes_in ?? 0;
        relay.bytes_out += d.bytes_out ?? 0;
      } else if (r.kind === "relay_auth_failed") {
        relay.auth_failed++;
      } else if (r.kind === "rate_limited") {
        rateLimited[d.kind] = (rateLimited[d.kind] ?? 0) + 1;
      } else if (r.kind === "relay_budget_exceeded") {
        rateLimited["relay_budget"] = (rateLimited["relay_budget"] ?? 0) + 1;
      } else if (r.kind === "client_error") {
        errors[d.code] = (errors[d.code] ?? 0) + 1;
      } else if (r.kind === "pairing") {
        pairing[d.event] = (pairing[d.event] ?? 0) + 1;
      } else if (r.kind === "connection_report") {
        if (d.selected) selected[d.selected] = (selected[d.selected] ?? 0) + 1;
        if (d.started_on) startedOn[d.started_on] = (startedOn[d.started_on] ?? 0) + 1;
        if (d.key_exchange) keyExchange[d.key_exchange] = (keyExchange[d.key_exchange] ?? 0) + 1;
        if (typeof d.upgrade_ms === "number") upgradeMs.push(d.upgrade_ms);
        if (typeof d.first_byte_ms === "number") firstByteMs.push(d.first_byte_ms);
        for (const route of d.routes ?? []) {
          if (route.state === "blocked" || route.state === "failed") {
            const reason = String(route.reason ?? "unknown");
            blocked[route.route] ??= {};
            blocked[route.route][reason] = (blocked[route.route][reason] ?? 0) + 1;
          }
        }
      }
    }
    return {
      since: new Date(sinceMs).toISOString(),
      events: byKind,
      relay,
      pairing,
      rate_limited: rateLimited,
      errors,
      sessions: {
        started_on: startedOn,
        selected_route: selected,
        key_exchange: keyExchange,
        upgrade_ms: percentiles(upgradeMs),
        first_byte_ms: percentiles(firstByteMs),
        blocked_routes: blocked,
      },
    };
  }

  /** Error reports since `sinceMs`, grouped by code, plus the most recent ones in full. */
  async errors(sinceMs: number, code: string | undefined, limit: number): Promise<unknown> {
    const rows = this.ctx.storage.sql
      .exec<{ ts: number; data: string }>(
        "SELECT ts, data FROM events WHERE kind = 'client_error' AND ts >= ? ORDER BY ts DESC",
        sinceMs,
      )
      .toArray();
    const groups: Record<string, any> = {};
    const recent: unknown[] = [];
    for (const r of rows) {
      const d = JSON.parse(r.data);
      const at = new Date(r.ts).toISOString();
      const g = (groups[d.code] ??= {
        code: d.code, count: 0, first_at: at, last_at: at, last_message: d.message,
        components: {}, stages: {}, versions: {}, platforms: {}, runs: new Set<string>(),
      });
      g.count++;
      g.first_at = at; // rows come newest first
      for (const [k, f] of [["components", "component"], ["stages", "stage"], ["versions", "version"], ["platforms", "platform"]] as const) {
        const v = d[f] ?? "?";
        g[k][v] = (g[k][v] ?? 0) + 1;
      }
      if (d.session) g.runs.add(d.session);
      if ((!code || d.code === code) && recent.length < Math.min(limit, 200)) recent.push({ at, ...d });
    }
    const list = Object.values(groups)
      .map((g: any) => ({ ...g, runs: g.runs.size }))
      .sort((a: any, b: any) => b.count - a.count);
    return { since: new Date(sinceMs).toISOString(), total: rows.length, groups: list, recent };
  }

  async sessions(sinceMs: number, limit: number): Promise<unknown[]> {
    return this.ctx.storage.sql
      .exec<{ ts: number; data: string }>(
        "SELECT ts, data FROM events WHERE kind = 'connection_report' AND ts >= ? ORDER BY ts DESC LIMIT ?",
        sinceMs,
        Math.max(1, Math.min(limit, 5000)),
      )
      .toArray()
      .map((r) => ({ at: new Date(r.ts).toISOString(), ...JSON.parse(r.data) }));
  }

  async session(id: string): Promise<{ reports: unknown[]; errors: unknown[] }> {
    const rows = this.ctx.storage.sql
      .exec<{ ts: number; kind: string; data: string }>(
        "SELECT ts, kind, data FROM events WHERE kind IN ('connection_report', 'client_error') AND json_extract(data, '$.session') = ? ORDER BY ts LIMIT 200",
        String(id).slice(0, 16),
      )
      .toArray()
      .map((r) => ({ kind: r.kind, at: new Date(r.ts).toISOString(), ...JSON.parse(r.data) }));
    return {
      reports: rows.filter((r) => r.kind === "connection_report"),
      errors: rows.filter((r) => r.kind === "client_error"),
    };
  }

  async recent(limit: number): Promise<unknown[]> {
    return this.ctx.storage.sql
      .exec<{ ts: number; kind: string; data: string }>(
        "SELECT ts, kind, data FROM events ORDER BY ts DESC LIMIT ?",
        Math.min(limit, 500),
      )
      .toArray()
      .map((r) => ({ at: new Date(r.ts).toISOString(), kind: r.kind, ...JSON.parse(r.data) }));
  }
}

function percentiles(xs: number[]) {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const at = (p: number) => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  return { n: s.length, p50: at(0.5), p90: at(0.9), max: s[s.length - 1] };
}

// Telemetry: server-side record of how connections were made. Metadata only.
//
// Recorded: relay sessions (transport, protocol version, duration, bytes, country, ASN),
// pairing outcomes, ICE server hand-outs, and each client's connection report (which
// routes it tried, which worked, which were blocked and why, which one it settled on, and
// how long the upgrade took), rate limit hits and rooms over their relay budget. Never recorded: IP addresses, packet contents, pairing
// codes, keys. Endpoint ids are cut to 8 hex characters.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./index";

const KEEP_DAYS = 30;

export class Telemetry extends DurableObject<Env> {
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
      } else if (r.kind === "pairing") {
        pairing[d.event] = (pairing[d.event] ?? 0) + 1;
      } else if (r.kind === "connection_report") {
        if (d.selected) selected[d.selected] = (selected[d.selected] ?? 0) + 1;
        if (d.started_on) startedOn[d.started_on] = (startedOn[d.started_on] ?? 0) + 1;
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
      sessions: {
        started_on: startedOn,
        selected_route: selected,
        upgrade_ms: percentiles(upgradeMs),
        first_byte_ms: percentiles(firstByteMs),
        blocked_routes: blocked,
      },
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

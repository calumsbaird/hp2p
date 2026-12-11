// Example telemetry reader (see wrangler.jsonc). No access control: it is for local tests.
// A real dashboard puts this behind its own sign-in (for example Cloudflare Access).
import type { Telemetry } from "../../src/telemetry";

interface Env {
  HP2P_TELEMETRY: DurableObjectNamespace<Telemetry>;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const t = env.HP2P_TELEMETRY.get(env.HP2P_TELEMETRY.idFromName("global")); // TELEMETRY_INSTANCE
    const since = Date.now() - Number(url.searchParams.get("hours") ?? "24") * 3600_000;
    const limit = Number(url.searchParams.get("recent") ?? "50");
    if (url.pathname === "/summary") {
      return Response.json({ summary: await t.summary(since), recent: await t.recent(limit) });
    }
    if (url.pathname === "/errors") {
      return Response.json(await t.errors(since, url.searchParams.get("code") ?? undefined, limit));
    }
    if (url.pathname === "/sessions") return Response.json(await t.sessions(since, limit));
    if (url.pathname === "/session") return Response.json(await t.session(url.searchParams.get("id") ?? ""));
    return new Response("not found", { status: 404 });
  },
};

// Security key groups: the devices that enrolled with one security key (see
// crates/hp2p/src/key.rs). A Mailbox instance named "key-<group>" keeps the list and each
// device's lobby, as an invite's lobby does.
//
//   GET  /key/config                         -> {rp_id}: the WebAuthn relying party (index.ts)
//   GET  /key/<group>/host?token=&dev=&name= WebSocket: an enrolled device's lobby (hibernates)
//   GET  /key/<group>/wait?token=&dev=&name=&wait=  the same over HTTPS: a JSON array of knocks
//   GET  /key/<group>/devices?token=         -> [{id, name, online, seen}]
//   POST /key/<group>/knock?token= {dev, from?, temp?} -> {nameplate}: a fresh mailbox
//   POST /key/<group>/forget?token= {dev}    take a device off the list
//   GET  /key/<group>/state?token=           -> a device group's signed state (crates/hp2p/src/group.rs)
//   POST /key/<group>/state?token=           keep it (the body, as is)
//
// The group id is the first 16 bytes of SHA-256(token), so index.ts checks the token without
// storing anything. The token only keeps strangers out of the list: the pairing that
// follows a knock is SPAKE2 with a password derived from the key, which this Worker never
// sees, so it can neither pair with a device nor sit between two of them. Names arrive
// sealed by the devices; to this Worker they are opaque.
//
// A device group (group.rs) uses the same lobby under a token from its group secret, and
// keeps a copy of its signed state here so a device that was off for months finds the
// newest root list and revocations. Every statement in it is signed by the group's roots
// and checked by the devices: this Worker can hold a newer copy back, but can't forge one.
// It is kept in chunks, since one Durable Object value holds at most 128 KiB.

export const KEY_GROUP = /^\/key\/([0-9a-f]{32})\/(host|wait|devices|knock|forget|state)$/;
const DEV = /^[0-9a-f]{16}$/;
const NAME = /^[A-Za-z0-9_-]{1,400}$/;
export const MAX_DEVICES = 32;
export const KNOCKS_PER_HOUR = 120; // per group
const POLL_ONLINE_MS = 40_000;
const POLL_MAX_WAIT_MS = 25_000;
const IDLE_DAYS = 180; // a device not seen for this long is dropped
export const MAX_STATE_BYTES = 2 * 1024 * 1024;
const STATE_CHUNK = 100 * 1024;

export interface KeyDeviceState {
  name: string;
  seen: number;
  polled: number;
}

export interface KeyState {
  devices: Record<string, KeyDeviceState>;
  knocks: number[];
  pending: Record<string, string[]>;
}

/** Whether `token` (hex, 32 bytes) is the token of `group`. */
export async function tokenMatches(group: string, token: string | null): Promise<boolean> {
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return false;
  const bytes = new Uint8Array(token.match(/../g)!.map((h) => parseInt(h, 16)));
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const hex = [...d.slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return hex === group;
}

/** The part of a Mailbox Durable Object that a key group uses. */
export interface KeyHost {
  ctx: DurableObjectState;
  allocate(): Promise<string | null>;
  telemetry(kind: string, data: Record<string, unknown>): Promise<void>;
}

const waiters = new WeakMap<DurableObjectState, Map<string, (msgs: string[]) => void>>();
function waiterMap(ctx: DurableObjectState) {
  let m = waiters.get(ctx);
  if (!m) waiters.set(ctx, (m = new Map()));
  return m;
}

async function load(ctx: DurableObjectState): Promise<KeyState> {
  return (await ctx.storage.get<KeyState>("key")) ?? { devices: {}, knocks: [], pending: {} };
}

async function save(ctx: DurableObjectState, st: KeyState) {
  await ctx.storage.put("key", st);
  const alarm = await ctx.storage.getAlarm();
  if (!alarm) await ctx.storage.setAlarm(Date.now() + 86400_000);
}

function online(ctx: DurableObjectState, id: string, d: KeyDeviceState, now: number): boolean {
  return ctx.getWebSockets(`dev:${id}`).length > 0 || now - d.polled < POLL_ONLINE_MS;
}

/** Register (or refresh) a device; false when the group is full of online devices. */
function register(ctx: DurableObjectState, st: KeyState, dev: string, name: string, now: number): boolean {
  if (!st.devices[dev] && Object.keys(st.devices).length >= MAX_DEVICES) {
    const offline = Object.entries(st.devices)
      .filter(([id, d]) => !online(ctx, id, d, now))
      .sort((a, b) => a[1].seen - b[1].seen);
    if (!offline.length) return false;
    delete st.devices[offline[0][0]];
    delete st.pending[offline[0][0]];
  }
  const cur = st.devices[dev];
  st.devices[dev] = { name, seen: now, polled: cur?.polled ?? 0 };
  return true;
}

export async function keyGroup(host: KeyHost, url: URL, request: Request): Promise<Response> {
  const { ctx } = host;
  const action = url.pathname.split("/")[3] ?? "";
  const now = Date.now();
  const st = await load(ctx);

  if (action === "devices" && request.method === "GET") {
    return Response.json(
      Object.entries(st.devices).map(([id, d]) => ({
        id,
        name: d.name,
        online: online(ctx, id, d, now),
        seen: Math.floor((online(ctx, id, d, now) ? now : d.seen) / 1000),
      })),
      { headers: { "cache-control": "no-store" } },
    );
  }

  if (action === "state" && request.method === "GET") {
    const n = (await ctx.storage.get<number>("state:n")) ?? 0;
    if (!n) return new Response("no state yet", { status: 404 });
    const parts = await ctx.storage.get<string>([...Array(n).keys()].map((i) => `state:${i}`));
    let text = "";
    for (let i = 0; i < n; i++) text += parts.get(`state:${i}`) ?? "";
    return new Response(text, { headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }

  if (action === "state" && request.method === "POST") {
    const len = Number(request.headers.get("content-length") ?? 0);
    if (len > MAX_STATE_BYTES) return new Response("too large", { status: 413 });
    const text = await request.text();
    if (text.length > MAX_STATE_BYTES) return new Response("too large", { status: 413 });
    try {
      const v = JSON.parse(text);
      if (!v || !Array.isArray(v.rosters)) throw new Error();
    } catch {
      return new Response("expected a group bundle", { status: 400 });
    }
    const old = (await ctx.storage.get<number>("state:n")) ?? 0;
    const entries: Record<string, string | number> = {};
    let n = 0;
    for (let i = 0; i < text.length; i += STATE_CHUNK) entries[`state:${n++}`] = text.slice(i, i + STATE_CHUNK);
    entries["state:n"] = n;
    await ctx.storage.put(entries);
    if (old > n) await ctx.storage.delete([...Array(old - n).keys()].map((i) => `state:${n + i}`));
    if (!(await ctx.storage.getAlarm())) await ctx.storage.setAlarm(Date.now() + 86400_000);
    return new Response(null, { status: 204 });
  }

  if (action === "knock" && request.method === "POST") {
    let body: { dev?: unknown; from?: unknown; temp?: unknown } = {};
    try {
      body = await request.json();
    } catch {}
    const dev = typeof body.dev === "string" && DEV.test(body.dev) ? body.dev : null;
    const from = typeof body.from === "string" && DEV.test(body.from) ? body.from : null;
    const d = dev ? st.devices[dev] : undefined;
    if (!dev || !d) return new Response("no such device in this group", { status: 404 });
    if (!online(ctx, dev, d, now)) return new Response("that device isn't online", { status: 409 });
    st.knocks = st.knocks.filter((t) => now - t < 3600_000);
    if (st.knocks.length >= KNOCKS_PER_HOUR) {
      return new Response("too many pairings in this group, try again later", { status: 429, headers: { "retry-after": "600" } });
    }
    st.knocks.push(now);
    const nameplate = await host.allocate();
    if (!nameplate) return new Response("no free pairing slot, try again", { status: 503 });
    const knock = JSON.stringify({ type: "knock", nameplate: Number(nameplate), from, temp: body.temp === true });
    const socks = ctx.getWebSockets(`dev:${dev}`);
    for (const ws of socks) {
      try {
        ws.send(knock);
      } catch {}
    }
    if (!socks.length) {
      const w = waiterMap(ctx).get(dev);
      if (w) {
        waiterMap(ctx).delete(dev);
        w([knock]);
      } else {
        (st.pending[dev] ??= []).push(knock);
        st.pending[dev] = st.pending[dev].slice(-8);
      }
    }
    await save(ctx, st);
    await host.telemetry("key", { event: "knock", temp: body.temp === true, enrolled: !!from });
    return Response.json({ nameplate: Number(nameplate) });
  }

  if (action === "forget" && request.method === "POST") {
    let dev: unknown;
    try {
      dev = (await request.json<{ dev?: unknown }>()).dev;
    } catch {}
    if (typeof dev !== "string" || !DEV.test(dev)) return new Response("which device?", { status: 400 });
    delete st.devices[dev];
    delete st.pending[dev];
    for (const ws of ctx.getWebSockets(`dev:${dev}`)) {
      try {
        ws.send(JSON.stringify({ type: "gone", why: "left the group" }));
        ws.close(1000, "left the group");
      } catch {}
    }
    await save(ctx, st);
    return new Response(null, { status: 204 });
  }

  // A device's own lobby.
  const dev = url.searchParams.get("dev") ?? "";
  const name = url.searchParams.get("name") ?? "";
  if (!DEV.test(dev) || !NAME.test(name)) return new Response("bad device id or name", { status: 400 });

  if (action === "host") {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade", { status: 426 });
    }
    if (!register(ctx, st, dev, name, now)) return new Response("this group has too many devices online", { status: 429 });
    const { 0: client, 1: server } = new WebSocketPair();
    ctx.acceptWebSocket(server, ["key", `dev:${dev}`]);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
    for (const k of st.pending[dev]?.splice(0) ?? []) server.send(k);
    await save(ctx, st);
    return new Response(null, { status: 101, webSocket: client });
  }

  if (action === "wait" && request.method === "GET") {
    if (!register(ctx, st, dev, name, now)) return new Response("this group has too many devices online", { status: 429 });
    st.devices[dev].polled = now;
    let msgs = st.pending[dev]?.splice(0) ?? [];
    await save(ctx, st);
    const wait = Math.min(Number(url.searchParams.get("wait") ?? POLL_MAX_WAIT_MS) || 0, POLL_MAX_WAIT_MS);
    if (!msgs.length && wait > 0) {
      const map = waiterMap(ctx);
      msgs = await new Promise<string[]>((resolve) => {
        map.get(dev)?.([]);
        map.set(dev, resolve);
        setTimeout(() => {
          if (map.get(dev) === resolve) {
            map.delete(dev);
            resolve([]);
          }
        }, wait);
      });
      const cur = await load(ctx);
      if (cur.devices[dev]) {
        cur.devices[dev].polled = Date.now();
        cur.devices[dev].seen = Date.now();
        await save(ctx, cur);
      }
    }
    return Response.json(msgs.map((m) => JSON.parse(m)));
  }

  return new Response("not found", { status: 404 });
}

/** A lobby socket closed: remember when its device was last online. */
export async function keySocketClosed(ctx: DurableObjectState, ws: WebSocket) {
  const tag = ctx.getTags(ws).find((t) => t.startsWith("dev:"));
  if (!tag) return;
  const st = await ctx.storage.get<KeyState>("key");
  const d = st?.devices[tag.slice(4)];
  if (!st || !d) return;
  d.seen = Date.now();
  await ctx.storage.put("key", st);
}

/** The daily alarm: drop devices gone for months, and the whole group once it's empty. */
export async function keyAlarm(ctx: DurableObjectState): Promise<boolean> {
  const st = await ctx.storage.get<KeyState>("key");
  if (!st) return false;
  const now = Date.now();
  for (const [id, d] of Object.entries(st.devices)) {
    if (!online(ctx, id, d, now) && now - d.seen > IDLE_DAYS * 86400_000) {
      delete st.devices[id];
      delete st.pending[id];
    }
  }
  if (!Object.keys(st.devices).length && !ctx.getWebSockets("key").length) {
    await ctx.storage.deleteAll();
    return true;
  }
  await ctx.storage.put("key", st);
  await ctx.storage.setAlarm(now + 86400_000);
  return true;
}

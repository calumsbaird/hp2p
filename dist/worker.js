// hp2p download server: serves Linux builds from an R2 bucket and lets this repository's CI
// upload them with GitHub's short-lived OIDC tokens, so no Cloudflare or GitHub keys are stored
// anywhere. Builds are kept by commit (builds/<commit>/...), and latest.json points at one of them,
// so rolling back is one pointer change.
//
//   GET  /<prefix>/install.sh              install script from the latest build
//   GET  /<prefix>/latest.json             { commit, published, files }
//   GET  /<prefix>/latest/<file>           a file from the latest build
//   GET  /<prefix>/<commit>/<file>         a file from one build
//   PUT  /<prefix>/upload/<commit>/<file>  CI only: store one file of the build for this commit
//   POST /<prefix>/publish/<commit>        CI only: check every checksum, then make it the latest

const COMMIT = /^[0-9a-f]{12}$/;
const FILE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const MAX_UPLOAD = 64 * 1024 * 1024;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const prefix = "/" + (env.PREFIX || "hp2p");
    if (url.pathname !== prefix && !url.pathname.startsWith(prefix + "/")) return text(404, "not found");
    const parts = url.pathname.slice(prefix.length).split("/").filter(Boolean);
    try {
      if (request.method === "GET" || request.method === "HEAD") return await serve(env, parts, request);
      if (request.method === "PUT" && parts[0] === "upload" && parts.length === 3) return await upload(env, request, parts[1], parts[2]);
      if (request.method === "POST" && parts[0] === "publish" && parts.length === 2) return await publish(env, request, parts[1]);
      return text(405, "method not allowed");
    } catch (e) {
      if (e instanceof HttpError) return text(e.status, e.message);
      console.error("hp2p-dist", e && e.stack || e);
      return text(500, "internal error");
    }
  },
};

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function text(status, body, headers = {}) {
  return new Response(body + "\n", { status, headers: { "content-type": "text/plain; charset=utf-8", ...headers } });
}

async function latest(env) {
  const obj = await env.BUILDS.get("latest.json");
  return obj ? obj.json() : null;
}

async function serve(env, parts, request) {
  if (parts.length === 0) {
    const l = await latest(env);
    return text(200, l ? `hp2p builds. Latest: ${l.commit}, published ${l.published}.` : "hp2p builds. Nothing published yet.");
  }
  let key, immutable = false;
  if (parts.length === 1 && parts[0] === "latest.json") {
    const l = await latest(env);
    if (!l) return text(404, "nothing published yet");
    return new Response(JSON.stringify(l, null, 2) + "\n", { headers: { "content-type": "application/json", "cache-control": "no-cache" } });
  } else if (parts.length === 1 && parts[0] === "install.sh") {
    const l = await latest(env);
    if (!l) return text(404, "nothing published yet");
    key = `builds/${l.commit}/install.sh`;
  } else if (parts.length === 2 && parts[0] === "latest" && FILE.test(parts[1])) {
    const l = await latest(env);
    if (!l) return text(404, "nothing published yet");
    key = `builds/${l.commit}/${parts[1]}`;
  } else if (parts.length === 2 && COMMIT.test(parts[0]) && FILE.test(parts[1])) {
    key = `builds/${parts[0]}/${parts[1]}`;
    immutable = true;
  } else {
    return text(404, "not found");
  }
  const obj = request.method === "HEAD" ? await env.BUILDS.head(key) : await env.BUILDS.get(key);
  if (!obj) return text(404, "not found");
  const name = key.split("/").pop();
  const type = name.endsWith(".tar.gz") ? "application/gzip" : name.endsWith(".sh") ? "text/x-shellscript; charset=utf-8" : "text/plain; charset=utf-8";
  return new Response(request.method === "HEAD" ? null : obj.body, {
    headers: {
      "content-type": type,
      "content-length": String(obj.size),
      "etag": obj.httpEtag,
      "cache-control": immutable ? "public, max-age=31536000, immutable" : "no-cache",
    },
  });
}

async function upload(env, request, commit, file) {
  if (!COMMIT.test(commit) || !FILE.test(file)) throw new HttpError(400, "bad commit or file name");
  const claims = await authorize(env, request);
  if (!claims.sha.startsWith(commit)) throw new HttpError(403, "a run may only upload the build of its own commit");
  const size = Number(request.headers.get("content-length"));
  if (!size || size > MAX_UPLOAD) throw new HttpError(413, "missing length or too large");
  if (await env.BUILDS.head(`builds/${commit}/.published`)) throw new HttpError(409, "this build is already published and can't change");
  await env.BUILDS.put(`builds/${commit}/${file}`, request.body, { customMetadata: { run: claims.run_id || "" } });
  return text(201, `stored ${commit}/${file}`);
}

async function publish(env, request, commit) {
  if (!COMMIT.test(commit)) throw new HttpError(400, "bad commit");
  const claims = await authorize(env, request);
  if (claims.event_name !== "workflow_dispatch" && !claims.sha.startsWith(commit)) throw new HttpError(403, "a push may only publish its own commit");
  const listed = await env.BUILDS.list({ prefix: `builds/${commit}/` });
  const files = listed.objects.map((o) => o.key.split("/").pop()).filter((f) => f !== ".published");
  const archives = files.filter((f) => f.endsWith(".tar.gz"));
  if (!archives.length || !files.includes("install.sh")) throw new HttpError(409, `build ${commit} is incomplete`);
  for (const a of archives) {
    const sum = await env.BUILDS.get(`builds/${commit}/${a}.sha256`);
    if (!sum) throw new HttpError(409, `${a} has no checksum`);
    const want = (await sum.text()).trim().split(/\s+/)[0];
    const obj = await env.BUILDS.get(`builds/${commit}/${a}`);
    const digest = new crypto.DigestStream("SHA-256");
    await obj.body.pipeTo(digest);
    const got = [...new Uint8Array(await digest.digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (got !== want) throw new HttpError(409, `${a} does not match its checksum`);
  }
  await env.BUILDS.put(`builds/${commit}/.published`, new Date().toISOString());
  const record = { commit, published: new Date().toISOString(), files: files.sort() };
  await env.BUILDS.put("latest.json", JSON.stringify(record), { httpMetadata: { contentType: "application/json" } });
  const removed = await prune(env, commit);
  console.log("hp2p-dist published", commit, "pruned", removed.length);
  return new Response(JSON.stringify({ ...record, removed }, null, 2) + "\n", { headers: { "content-type": "application/json" } });
}

// Keep the newest KEEP builds (and always the latest); older ones are deleted.
async function prune(env, current) {
  const keep = Number(env.KEEP || 30);
  const builds = new Map();
  let cursor;
  do {
    const page = await env.BUILDS.list({ prefix: "builds/", cursor });
    for (const o of page.objects) {
      const c = o.key.split("/")[1];
      const b = builds.get(c) || { keys: [], at: 0 };
      b.keys.push(o.key);
      b.at = Math.max(b.at, o.uploaded.getTime());
      builds.set(c, b);
    }
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  const old = [...builds.entries()].filter(([c]) => c !== current).sort((a, b) => b[1].at - a[1].at).slice(Math.max(keep - 1, 0));
  for (const [, b] of old) await env.BUILDS.delete(b.keys);
  return old.map(([c]) => c);
}

// GitHub Actions OIDC: the token must come from this repository's workflow on main.
let jwks = { at: 0, keys: [] };

async function authorize(env, request) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "");
  if (!token || token === auth) throw new HttpError(401, "missing token");
  const [h, p, s] = token.split(".");
  if (!s) throw new HttpError(401, "bad token");
  let header, claims;
  try {
    header = JSON.parse(b64text(h));
    claims = JSON.parse(b64text(p));
  } catch {
    throw new HttpError(401, "bad token");
  }
  if (header.alg !== "RS256") throw new HttpError(401, "bad token");
  const key = await signingKey(env, header.kid);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64bytes(s), new TextEncoder().encode(`${h}.${p}`));
  if (!ok) throw new HttpError(401, "bad signature");
  const now = Date.now() / 1000;
  const issuer = env.ISSUER || "https://token.actions.githubusercontent.com";
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== issuer || !aud.includes(env.AUDIENCE) || !(claims.exp > now - 60) || (claims.nbf && claims.nbf > now + 60)) {
    throw new HttpError(401, "token not valid here");
  }
  const workflow = `${env.REPOSITORY}/.github/workflows/${env.WORKFLOW}@refs/heads/main`;
  if (String(claims.repository_id) !== String(env.REPOSITORY_ID) || claims.repository !== env.REPOSITORY ||
      claims.ref !== "refs/heads/main" || claims.workflow_ref !== workflow || typeof claims.sha !== "string") {
    throw new HttpError(403, "only this repository's workflow on main may publish");
  }
  return claims;
}

async function signingKey(env, kid) {
  const url = env.JWKS_URL || "https://token.actions.githubusercontent.com/.well-known/jwks";
  let jwk = Date.now() - jwks.at < 600_000 && jwks.keys.find((k) => k.kid === kid);
  if (!jwk) {
    const res = await fetch(url);
    if (!res.ok) throw new HttpError(503, "can't fetch signing keys");
    jwks = { at: Date.now(), keys: (await res.json()).keys || [] };
    jwk = jwks.keys.find((k) => k.kid === kid);
  }
  if (!jwk) throw new HttpError(401, "unknown signing key");
  return crypto.subtle.importKey("jwk", { kty: jwk.kty, n: jwk.n, e: jwk.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
}

function b64bytes(s) {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function b64text(s) {
  return new TextDecoder().decode(b64bytes(s));
}

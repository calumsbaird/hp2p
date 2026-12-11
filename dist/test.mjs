// Quick checks for the download server (a few seconds): node dist/test.mjs
// Runs it under wrangler dev with a local R2 bucket and a stand-in for GitHub's signing keys.
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { generateKeyPairSync, createSign, createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" };
const keys = createServer((_, res) => res.end(JSON.stringify({ keys: [jwk] })));
await new Promise((r) => keys.listen(0, "127.0.0.1", r));
const JWKS = `http://127.0.0.1:${keys.address().port}/jwks`;
const ISS = "https://issuer.test";
const port = 8800 + Math.floor(Math.random() * 100);
const wrangler = join(here, "../worker/node_modules/.bin/wrangler");
const dev = spawn(wrangler, ["dev", "--config", join(here, "wrangler.jsonc"), "--port", String(port), "--ip", "127.0.0.1",
  "--persist-to", mkdtempSync(join(tmpdir(), "hp2p-dist-")), "--var", `JWKS_URL:${JWKS}`, "--var", `ISSUER:${ISS}`, "--var", "KEEP:2"],
  { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CI: "1" } });
let log = "";
dev.stdout.on("data", (d) => (log += d));
dev.stderr.on("data", (d) => (log += d));
const base = `http://127.0.0.1:${port}/hp2p`;
for (let i = 0; ; i++) {
  try { await fetch(base); break; } catch { if (i > 100) { console.error(log); process.exit(1); } await new Promise((r) => setTimeout(r, 200)); }
}

const b64 = (b) => Buffer.from(b).toString("base64url");
function token(over = {}) {
  const now = Math.floor(Date.now() / 1000);
  const c = { iss: ISS, aud: "hp2p-dist", exp: now + 300, nbf: now - 5, repository: "calumsbaird/hp2p", repository_id: "1493102712",
    ref: "refs/heads/main", workflow_ref: "calumsbaird/hp2p/.github/workflows/linux.yml@refs/heads/main", sha: "a".repeat(40), event_name: "push", run_id: "1", ...over };
  const hp = `${b64(JSON.stringify({ alg: "RS256", kid: "k1" }))}.${b64(JSON.stringify(c))}`;
  return `${hp}.${b64(createSign("RSA-SHA256").update(hp).sign(privateKey))}`;
}
const put = (path, body, tok = token()) => fetch(`${base}/upload/${path}`, { method: "PUT", body, headers: { authorization: `Bearer ${tok}` } });
const pub = (c, tok = token()) => fetch(`${base}/publish/${c}`, { method: "POST", headers: { authorization: `Bearer ${tok}` } });
const tar = (s) => Buffer.from(`fake archive ${s}`);
const sum = (b, n) => `${createHash("sha256").update(b).digest("hex")}  ${n}\n`;
async function build(c, sha, bad = false) {
  const t = token({ sha });
  const a = tar(c), n = "hp2p-x86_64-linux.tar.gz";
  for (const [f, b] of [[n, a], [`${n}.sha256`, bad ? sum(Buffer.from("x"), n) : sum(a, n)], ["install.sh", `#!/bin/sh\necho ${c}\n`]]) {
    assert.equal((await put(`${c}/${f}`, b, t)).status, 201, f);
  }
  return pub(c, t);
}

let passed = 0;
async function check(name, fn) { await fn(); passed++; console.log("ok", name); }
const A = "a".repeat(12), B = "b".repeat(12), C = "c".repeat(12), D = "d".repeat(12);
try {
  await check("nothing published yet", async () => assert.equal((await fetch(`${base}/install.sh`)).status, 404));
  await check("upload needs a token", async () => assert.equal((await fetch(`${base}/upload/${A}/x`, { method: "PUT", body: "x" })).status, 401));
  await check("a forged signature is refused", async () => {
    const t = token().split("."); t[1] = b64(JSON.stringify({ ...JSON.parse(Buffer.from(t[1], "base64url")), sha: "b".repeat(40) }));
    assert.equal((await put(`${B}/x`, "x", t.join("."))).status, 401);
  });
  await check("pull requests, other branches, other repos and other workflows are refused", async () => {
    for (const over of [{ ref: "refs/pull/1/merge" }, { ref: "refs/heads/dev" }, { repository_id: "1" }, { repository: "someone/hp2p" },
      { workflow_ref: "calumsbaird/hp2p/.github/workflows/other.yml@refs/heads/main" }]) {
      assert.equal((await put(`${A}/x`, "x", token(over))).status, 403, JSON.stringify(over));
    }
    assert.equal((await put(`${A}/x`, "x", token({ aud: "other" }))).status, 401);
    assert.equal((await put(`${A}/x`, "x", token({ exp: 1 }))).status, 401);
  });
  await check("a run uploads only its own commit", async () => assert.equal((await put(`${B}/x`, "x")).status, 403));
  await check("publish refuses a checksum mismatch", async () => {
    const r = await build(C, C + "0".repeat(28), true);
    assert.equal(r.status, 409);
    assert.match(await r.text(), /checksum/);
  });
  await check("publish makes it the latest, by pointer", async () => {
    assert.equal((await build(A, "a".repeat(40))).status, 200);
    assert.equal((await (await fetch(`${base}/latest.json`)).json()).commit, A);
    assert.equal(await (await fetch(`${base}/install.sh`)).text(), `#!/bin/sh\necho ${A}\n`);
    assert.deepEqual(Buffer.from(await (await fetch(`${base}/latest/hp2p-x86_64-linux.tar.gz`)).arrayBuffer()), tar(A));
    assert.match((await fetch(`${base}/${A}/hp2p-x86_64-linux.tar.gz`)).headers.get("cache-control"), /immutable/);
  });
  await check("a published build can't change", async () => assert.equal((await put(`${A}/install.sh`, "x")).status, 409));
  await check("a newer build takes over, and a manual run can roll back", async () => {
    assert.equal((await build(B, "b".repeat(40))).status, 200);
    assert.equal((await (await fetch(`${base}/latest.json`)).json()).commit, B);
    assert.equal((await pub(A, token({ sha: "b".repeat(40) }))).status, 403, "a push can't publish another commit");
    assert.equal((await pub(A, token({ sha: "b".repeat(40), event_name: "workflow_dispatch" }))).status, 200);
    assert.equal(await (await fetch(`${base}/install.sh`)).text(), `#!/bin/sh\necho ${A}\n`);
  });
  await check("old builds are pruned, keeping the latest", async () => {
    assert.equal((await build(D, "d".repeat(40))).status, 200);
    const left = await Promise.all([A, B, C, D].map(async (c) => (await fetch(`${base}/${c}/install.sh`)).status));
    assert.deepEqual(left, [200, 404, 404, 200], "with KEEP=2, the latest and the most recently published other build (A, rolled back to) stay");
  });
  await check("install.sh installs the latest and a chosen build, checking the checksum", async () => {
    const E = "e".repeat(12), t = token({ sha: "e".repeat(40) }), w = mkdtempSync(join(tmpdir(), "hp2p-inst-"));
    const arch = process.arch === "arm64" ? "aarch64" : "x86_64", n = `hp2p-${arch}-linux.tar.gz`;
    writeFileSync(join(w, "hp2p"), `#!/bin/sh\necho "hp2p 0.1.0 (${E})"\n`); chmodSync(join(w, "hp2p"), 0o755);
    execFileSync("tar", ["-C", w, "-czf", join(w, n), "hp2p"]);
    const a = readFileSync(join(w, n));
    for (const [f, b] of [[n, a], [`${n}.sha256`, sum(a, n)], ["install.sh", readFileSync(join(here, "../install.sh"))]]) {
      assert.equal((await put(`${E}/${f}`, b, t)).status, 201, f);
    }
    assert.equal((await pub(E, t)).status, 200);
    const sh = await (await fetch(`${base}/install.sh`)).text();
    const run = (env) => execFileSync("sh", ["-c", sh], { env: { ...process.env, HP2P_DIST: base, HP2P_INSTALL_DIR: join(w, "bin"), ...env } }).toString();
    assert.match(run({}), new RegExp(`Installed hp2p 0.1.0 \\(${E}\\)`));
    assert.match(run({ HP2P_VERSION: E }), new RegExp(`${base}/${E}/`));
  });
  console.log(`${passed} passed`);
} catch (e) {
  console.error(e, "\n--- wrangler ---\n", log.slice(-3000));
  process.exitCode = 1;
} finally {
  dev.kill();
  keys.close();
}

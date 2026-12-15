// App protocols, two hp2p daemons against a local Worker (`npm run dev` in worker/):
//   1. A and B pair with a code (and make a group).
//   2. B runs `hp2p serve test/echo SOCKET`, with a unix server of its own on SOCKET.
//   3. A runs `hp2p connect B test/echo`: B's server hears who opened the stream (A's
//      name and key, and the group), and its answer comes back on A's stdout.
//   4. hp2p's own protocols, and a peer B doesn't know, are refused.
// Usage: node test/app-e2e.mjs [BASE] [HP2P_BIN]
import { execFileSync, spawn } from "node:child_process";
import { rmSync, mkdirSync } from "node:fs";
import net from "node:net";
const [BASE = "http://localhost:8787", BIN = new URL("../target/debug/hp2p", import.meta.url).pathname] = process.argv.slice(2);
const ROOT = "/tmp/app-e2e";
const base = { ...process.env, HP2P_NO_REPORTS: "1" };
for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) delete base[k];
const envOf = (n) => ({ ...base, HP2P_HOME: `${ROOT}/${n}`, HP2P_NAME: n });
const cli = (n, args) => execFileSync(BIN, args, { env: envOf(n), encoding: "utf8" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const check = (ok, what) => {
  if (!ok) throw new Error(what);
  console.log("ok:", what);
};
for (const n of ["A", "B"]) try { cli(n, ["down"]); } catch {}
rmSync(ROOT, { recursive: true, force: true });
mkdirSync(ROOT, { recursive: true });
for (const n of ["A", "B"]) cli(n, ["up", "--worker", BASE]);

// 1. Pair.
{
  const p = spawn(BIN, ["pair"], { env: envOf("A") });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  let code;
  while (!(code = out.match(/\b\d+(-[a-z]+){4}\b/)?.[0])) await sleep(100);
  for (let i = 0; ; i++) {
    try { cli("B", ["pair", code]); break; } catch (e) {
      if (i >= 10 || !/isn't online/.test(String(e.stderr))) throw e;
      await sleep(2000);
    }
  }
  await new Promise((r) => p.on("exit", r));
}
await sleep(3000);
const group = JSON.parse(cli("A", ["status", "--json"]));
check(group.status.peers.length === 1, "A and B are paired");

// 2. B's app: a unix server that answers each stream with who opened it and what it sent.
const SOCK = `${ROOT}/echo.sock`;
const heard = [];
const server = net.createServer((c) => {
  let buf = "";
  c.on("data", (d) => {
    buf += d;
    const nl = buf.indexOf("\n");
    if (nl < 0 || c.head) return;
    c.head = JSON.parse(buf.slice(0, nl));
    heard.push(c.head);
    buf = buf.slice(nl + 1);
  });
  c.on("end", () => c.end(`from ${c.head?.peer}: ${buf.toUpperCase()}`));
});
await new Promise((r) => server.listen(SOCK, r));
const serving = spawn(BIN, ["serve", "test/echo", SOCK], { env: envOf("B") });
let served = "";
serving.stdout.on("data", (d) => (served += d));
while (!/now reach/.test(served)) await sleep(100);
check(true, "B serves test/echo");

// 3. A connects.
const peerB = JSON.parse(cli("A", ["status", "--json"])).status.peers[0].name;
const conn = spawn(BIN, ["connect", peerB, "test/echo"], { env: envOf("A") });
let out = "", err = "";
conn.stdout.on("data", (d) => (out += d));
conn.stderr.on("data", (d) => (err += d));
conn.stdin.end("hello over hp2p");
const code = await new Promise((r) => conn.on("exit", r));
check(code === 0, `connect exits cleanly (${err.trim()})`);
check(/HELLO OVER HP2P$/.test(out), `B's app answered: ${out}`);
const who = JSON.parse(err.trim().split("\n")[0]);
check(who.connected && who.peer === peerB, "A hears which device it reached");
const h = heard[0];
check(h && h.id && h.peer, `B's app hears who opened it: ${JSON.stringify(h)}`);
check(h.group && h.member, "and that it is a member of B's group");

// 4. Refusals.
for (const [args, what] of [[["connect", peerB, "hp2p/group"], "hp2p's own protocols"], [["connect", "nobody", "test/echo"], "an unknown peer"]]) {
  let refused = false;
  try { execFileSync(BIN, args, { env: envOf("A"), input: "", encoding: "utf8", stdio: "pipe" }); } catch { refused = true; }
  check(refused, `connect refuses ${what}`);
}

serving.kill();
server.close();
for (const n of ["A", "B"]) try { cli(n, ["down"]); } catch {}
console.log("app-e2e: all ok");

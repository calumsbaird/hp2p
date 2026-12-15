// Named device groups (`--group NAME`), three hp2p daemons against a local Worker
// (`npm run dev` in worker/). No browser: the CLI is the whole of it.
//   1. A and B pair with a code and no flag: the default group, as before.
//   2. A and C pair with `--group work`: a second group on A, the only one on C. B and C
//      never meet, and each group has its own roots and members.
//   3. Revoking C in `work` drops it on A; the default group doesn't notice.
//   4. `group leave --group work` leaves nothing of it behind on A.
// Usage: node test/group-names-e2e.mjs [BASE] [HP2P_BIN]
import { execFileSync, spawn } from "node:child_process";
import { rmSync, existsSync, readdirSync } from "node:fs";
const [BASE = "http://localhost:8787", BIN = new URL("../target/debug/hp2p", import.meta.url).pathname] = process.argv.slice(2);
const ROOT = "/tmp/group-names-e2e";
const base = { ...process.env, HP2P_NO_REPORTS: "1" };
for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) delete base[k];
const envOf = (n) => ({ ...base, HP2P_HOME: `${ROOT}/${n}`, HP2P_NAME: n });
const cli = (n, args) => execFileSync(BIN, args, { env: envOf(n), encoding: "utf8" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const check = (ok, what) => {
  if (!ok) throw new Error(what);
  console.log("ok:", what);
};
const NAMES = ["A", "B", "C"];
for (const n of NAMES) try { cli(n, ["down"]); } catch {}
rmSync(ROOT, { recursive: true, force: true });
for (const n of NAMES) cli(n, ["up", "--worker", BASE]);

async function pair(host, join, extra = []) {
  const p = spawn(BIN, ["pair", ...extra], { env: envOf(host) });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  const code = await new Promise((resolve) => {
    const t = setInterval(() => {
      const m = out.match(/\b\d+(-[a-z]+){4}\b/);
      if (m) {
        clearInterval(t);
        resolve(m[0]);
      }
    }, 100);
  });
  for (let i = 0; ; i++) {
    try {
      cli(join, ["pair", code, ...extra]);
      break;
    } catch (e) {
      if (i >= 10 || !/isn't online/.test(String(e.stderr))) throw e;
      await sleep(2000);
    }
  }
  await new Promise((r) => p.on("exit", r));
  await sleep(3000);
}
const members = (n, g) => {
  const out = cli(n, g ? ["group", "--group", g] : ["group"]);
  return out.split("\n").filter((l) => /^  \S+\s+[0-9a-f]{10}/.test(l)).map((l) => l.trim().split(/\s+/)[0]).sort().join(",");
};
const peers = (n) => cli(n, ["status"]);

// 1. The default group, as before.
await pair("A", "B");
check(members("A") === "A,B" && members("B") === "A,B", "A and B pair: the default group holds A and B");
check(!existsSync(`${ROOT}/A/groups`), "no named group yet");

// 2. A second group.
await pair("A", "C", ["--group", "work"]);
check(members("A", "work") === "A,C", "A and C pair with --group work: work holds A and C");
check(members("A") === "A,B", "A's default group still holds A and B only");
check(members("C", "work") === "A,C", "C sees the same work group");
check(/not in a group yet/.test(cli("C", ["group"])), "C has no default group");
const listA = cli("A", ["group", "list"]);
check(/^default\s/m.test(listA) && /^work\s/m.test(listA), "group list on A names default and work");
const gA = /group ([0-9a-f]{8})/.exec(cli("A", ["group"]))[1], wA = /group ([0-9a-f]{8})/.exec(cli("A", ["group", "--group", "work"]))[1];
check(gA !== wA, "the two groups are different groups");
check(existsSync(`${ROOT}/A/groups/work/group.json`) && existsSync(`${ROOT}/A/groups/work/member.key`), "work lives in groups/work/");
const rootsA = readdirSync(`${ROOT}/A/roots`).length + readdirSync(`${ROOT}/A/groups/work/roots`, { withFileTypes: true }).length;
check(rootsA >= 1, "A holds a root of one group at least");
check(!/\bC\b/.test(peers("B")) && !/\bB\b/.test(peers("C")), "B and C never paired");
let failed = false;
try { cli("A", ["group", "--group", "nope"]); } catch (e) { failed = /no group nope here/.test(String(e.stderr)); }
check(failed, "a group name that isn't here is an error, not a new group");
check(!existsSync(`${ROOT}/A/groups/nope`), "and leaves nothing behind");

// 3. Revoke C in work: from whichever of A or C holds work's root.
const workRoot = existsSync(`${ROOT}/A/groups/work/roots`) && readdirSync(`${ROOT}/A/groups/work/roots`).length ? "A" : "C";
console.log(cli(workRoot, ["group", "revoke", workRoot === "A" ? "C" : "A", "--group", "work"]).trim());
await sleep(6000);
const out = workRoot === "A" ? "C" : "A";
check(!members(workRoot, "work").includes(out), `${out} is out of work`);
check(!new RegExp(`\\b${out}\\b`).test(peers(workRoot)), `${workRoot} dropped its pairing with ${out}`);
check(members("A") === "A,B" && /\bB\b/.test(peers("A")), "the default group and A's pairing with B are untouched");

// 4. Leave work on whichever side is still in it.
if (workRoot === "A") {
  console.log(cli("A", ["group", "leave", "--group", "work"]).trim());
  check(!existsSync(`${ROOT}/A/groups/work`), "leaving work removes groups/work/");
  check(!/^work\s/m.test(cli("A", ["group", "list"])), "and group list no longer names it");
}
check(members("A") === "A,B", "A is still in the default group");

for (const n of NAMES) try { cli(n, ["down"]); } catch {}
console.log("PASS");

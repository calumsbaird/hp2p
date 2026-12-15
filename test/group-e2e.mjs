// Device groups, two hp2p daemons and a browser: Chromium with a virtual FIDO2 key (PRF),
// against a local Worker (`npm run dev` in worker/).
//   1. Daemons A and B pair with a code: one of them makes the group (a key file root).
//   2. The browser pairs with the daemon that holds no root: it joins, pending.
//   3. The daemon with the key file adds the security key as a root, and retires the key file.
//   4. The browser touches the key and signs itself in, then connects to the other daemon
//      through the group, with no code.
//   5. The browser is revoked: both daemons drop it.
// Usage: node test/group-e2e.mjs [BASE] [HP2P_BIN]; needs Playwright with Chromium.
import { createRequire } from "node:module";
import { execFileSync, spawn } from "node:child_process";
import { rmSync, readdirSync, existsSync } from "node:fs";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const [BASE = "http://localhost:8787", BIN = new URL("../target/debug/hp2p", import.meta.url).pathname] = process.argv.slice(2);
const ROOT = "/tmp/group-e2e";
const base = { ...process.env, HP2P_NO_REPORTS: "1" };
for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]) delete base[k];
const envOf = (n, extra = {}) => ({ ...base, HP2P_HOME: `${ROOT}/${n}`, HP2P_NAME: n, ...extra });
const cli = (n, args, extra = {}) => execFileSync(BIN, args, { env: envOf(n, extra), encoding: "utf8" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const check = (ok, what) => {
  if (!ok) throw new Error(what);
  console.log("ok:", what);
};
for (const n of ["A", "B"]) try { cli(n, ["down"]); } catch {}
rmSync(ROOT, { recursive: true, force: true });
for (const n of ["A", "B"]) cli(n, ["up", "--worker", BASE]);

// A code from `hp2p pair` on `host`, joined by `join` (a daemon) or returned (for the page).
function show(host) {
  const p = spawn(BIN, ["pair"], { env: envOf(host) });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  return new Promise((resolve) => {
    const t = setInterval(() => {
      const m = out.match(/\b\d+(-[a-z]+){4}\b/);
      if (m) {
        clearInterval(t);
        resolve({ code: m[0], done: new Promise((r) => p.on("exit", r)) });
      }
    }, 100);
  });
}
{
  const { code, done } = await show("A");
  cli("B", ["pair", code]);
  await done;
}
await sleep(3000);
const rootHolder = ["A", "B"].find((n) => existsSync(`${ROOT}/${n}/roots`) && readdirSync(`${ROOT}/${n}/roots`).length);
const other = rootHolder === "A" ? "B" : "A";
check(rootHolder, `the first pairing made a group, with its key file on ${rootHolder}`);
check(/a member/.test(cli(other, ["group"])), `${other} is a member`);

const browser = await chromium.launch();
const page = await browser.newPage();
const errors = [];
page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
page.on("pageerror", (e) => errors.push(String(e)));
const cdp = await page.context().newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
});
await page.goto(`${BASE}/?noreports`);
await page.waitForFunction(() => document.getElementById("version").textContent.length > 0);
const LIVE = ["relay", "upgrading", "direct", "turn", "relay-only"];
const connected = () =>
  page.waitForFunction((live) => live.includes(document.getElementById("status").dataset.state) || !document.getElementById("pairError").hidden, LIVE, { timeout: 60000 }).catch(async (e) => {
    console.log("page log:\n" + (await page.textContent("#log")));
    throw e;
  });

// 2. The browser pairs with the daemon that has no root: it joins the group, pending.
{
  const { code, done } = await show(other);
  await page.fill("#codeIn", code);
  await page.click("#joinBtn");
  await connected();
  await done;
}
await sleep(3000);
const st = JSON.parse(await page.evaluate(() => window.hp2pGroupStatus?.() ?? "null"));
check(st && !st.certified, "the browser joined the group, waiting for a root");

// 3. Set a security key up on the page, add it as a root on the key file's daemon, and
//    retire the key file.
await page.click("#closeBtn");
await page.waitForFunction(() => document.getElementById("version").textContent.length > 0);
await page.click("#keySetupLink");
await page.click("#keyMake");
await page.waitForSelector("#keyDevices:not([hidden])");
const prf = await page.evaluate(async () => {
  const c = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "localhost", userVerification: "required", allowCredentials: [],
    extensions: { prf: { eval: { first: new TextEncoder().encode("hp2p identity v1") } } } } });
  return [...new Uint8Array(c.getClientExtensionResults().prf.results.first)].map((b) => b.toString(16).padStart(2, "0")).join("");
});
console.log(cli(rootHolder, ["group", "add-key", "--rp", "localhost", "--label", "virtual key"], { HP2P_INSECURE_TEST_PRF: prf }).trim());
console.log(cli(rootHolder, ["group", "retire", "file", "--rp", "localhost"], { HP2P_INSECURE_TEST_PRF: prf }).trim());
check(!readdirSync(`${ROOT}/${rootHolder}/roots`).length, "the key file is gone");
await sleep(3000);
check(/list v3/.test(cli(other, ["group"])), `${other} has the new root list`);

// 4. The page picks the new list up from the Worker, and the key signs the browser in.
await page.reload();
await page.waitForSelector("#groupKeyBtn:not([hidden])", { timeout: 20000 });
await page.click("#groupKeyBtn");
await page.waitForFunction(() => JSON.parse(window.hp2pGroupStatus?.() ?? "null")?.certified, null, { timeout: 20000 });
check(true, "the security key signed the browser in");
// Connect to the daemon it never paired with, through the group.
await page.waitForFunction((n) => [...document.querySelectorAll("#groupList li")].some((li) => li.textContent.includes(n) && li.textContent.includes("online") && !li.querySelector("button").disabled), rootHolder, { timeout: 20000 });
await page.evaluate((n) => [...document.querySelectorAll("#groupList li")].find((li) => li.textContent.includes(n)).querySelector("button").click(), rootHolder);
await connected();
check(LIVE.includes(await page.getAttribute("#status", "data-state")), `the browser connected to ${rootHolder} with no code`);
await sleep(2000);
const peers = cli(rootHolder, ["status"]);
check(/Chrome/.test(peers), `${rootHolder} lists the browser, connected through the group`);

// 5. Revoke the browser: both daemons drop it.
const name = JSON.parse(await page.evaluate(() => window.hp2pGroupStatus())).members.find((m) => m.browser).name;
console.log(cli(rootHolder, ["group", "revoke", name, "--rp", "localhost"], { HP2P_INSECURE_TEST_PRF: prf }).trim());
await sleep(5000);
for (const n of ["A", "B"]) {
  const s = cli(n, ["status"]);
  check(!/browser-|Chrome/.test(s), `${n} dropped the browser`);
}
check(/revoked: 1/.test(cli(other, ["group"])), `${other} knows of the revocation`);
// The page learns it too, from the Worker's copy, the next time it loads.
await page.reload();
await page.waitForFunction(() => window.hp2pGroupStatus && document.getElementById("version").textContent.length > 0);
await sleep(3000);
check((await page.evaluate(() => window.hp2pGroupStatus())) === "null", "the revoked browser left the group");
console.log("page errors:", errors.length ? errors : "none");
for (const n of ["A", "B"]) cli(n, ["down"]);
await browser.close();
console.log("PASS");

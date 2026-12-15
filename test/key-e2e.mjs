// Browser <-> CLI through a security key: Chromium with a virtual FIDO2 key (PRF), against
// a local Worker (`npm run dev` in worker/) and an hp2p daemon.
// Usage: node test/key-e2e.mjs [BASE] [HP2P_BIN]; needs Playwright with Chromium.
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { rmSync } from "node:fs";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const [BASE = "http://localhost:8787", BIN = new URL("../target/debug/hp2p", import.meta.url).pathname] = process.argv.slice(2);
const HOME = "/tmp/kd-e2e";
const env = { ...process.env, HP2P_HOME: HOME, HP2P_NO_REPORTS: "1" };
for (const k of ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]) delete env[k];
const cli = (args, extra = {}) => execFileSync(BIN, args, { env: { ...env, ...extra }, encoding: "utf8" });
try { cli(["down"]); } catch {}
rmSync(HOME, { recursive: true, force: true });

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

// Set the key up from the page.
await page.click("#keySetupLink");
await page.click("#keyMake");
await page.waitForSelector("#keyDevices:not([hidden])");
console.log("setup:", await page.textContent("#keyNote"));

// The same PRF secret the page gets, handed to the CLI (it would read it from the key).
const prf = await page.evaluate(async () => {
  const c = await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "localhost", userVerification: "required", allowCredentials: [],
    extensions: { prf: { eval: { first: new TextEncoder().encode("hp2p identity v1") } } } } });
  return [...new Uint8Array(c.getClientExtensionResults().prf.results.first)].map((b) => b.toString(16).padStart(2, "0")).join("");
});
cli(["up", "--worker", BASE]);
console.log(cli(["key", "enroll", "--name", "home-box", "--rp", "localhost"], { HP2P_INSECURE_TEST_PRF: prf }).trim());
await new Promise((r) => setTimeout(r, 1500));

// Touch the key on the page: the daemon is listed, and Connect pairs with it.
await page.click("#keyBtn");
await page.waitForSelector("#keyList li");
const row = await page.textContent("#keyList li");
console.log("listed:", row.replace(/\s+/g, " "));
if (!row.includes("home-box") || !row.includes("online")) throw new Error("daemon not listed online");
await page.click("#keyList li button");
const LIVE = ["relay", "upgrading", "direct", "turn", "relay-only"];
await page.waitForFunction((live) => live.includes(document.getElementById("status").dataset.state) || document.getElementById("pairError").hidden === false, LIVE, { timeout: 60000 });
const state = await page.getAttribute("#status", "data-state");
console.log("page state:", state, await page.textContent("#statusText"));
if (!LIVE.includes(state)) throw new Error(await page.textContent("#pairError"));
await page.waitForTimeout(1500);
const st = cli(["status"]);
console.log(st.split("\n").filter((l) => /^\S/.test(l)).join("\n"));
if (!/browser-|Chrom/.test(st)) throw new Error("daemon doesn't show the browser");

const stored = await page.evaluate(() => Object.keys(localStorage).filter((k) => k.includes("pairings")));
console.log("browser kept the visit:", stored.length > 0);
if (stored.length) throw new Error("a visit was saved");
const { readdirSync } = await import("node:fs");
let files = [];
try { files = readdirSync(`${HOME}/peers`); } catch {}
console.log("daemon saved files for the visit:", files.length);
if (files.length) throw new Error("the daemon saved a visit");
console.log("page errors:", errors.length ? errors : "none");
cli(["down"]);
await browser.close();
console.log("PASS");

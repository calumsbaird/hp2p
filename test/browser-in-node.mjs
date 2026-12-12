// Runs the browser build of HP2P (wasm) inside Node, through the Worker. Node has fetch and
// WebSocket; RTCPeerConnection comes from the node-datachannel polyfill (libdatachannel),
// the same API a browser exposes. This is NOT a real-browser test.
//
//   node test/browser-in-node.mjs <pkg-node dir> <worker url> join CODE [secs] [--no-webrtc] [--save FILE]
//   node test/browser-in-node.mjs <pkg-node dir> <worker url> host [secs] [--save FILE]
//   node test/browser-in-node.mjs <pkg-node dir> <worker url> connect FILE [secs]
// --trace: a line a ping, "TRACE <ms since start> <round trip ms> <route> <state>" (test/nat).
// --send-mb N: after connecting, send an N MB file (random bytes) and check the peer confirms it.
// NDC_ROOT: a directory where `npm install node-datachannel` was run (default: cwd).
import { createRequire } from "node:module";
import { readFileSync, writeFileSync } from "node:fs";
const require = createRequire(import.meta.url);
const args = process.argv.slice(2);
const [pkgDir, worker, mode] = args;
const flag = (n) => args.includes(n);
const opt = (n) => (args.indexOf(n) >= 0 ? args[args.indexOf(n) + 1] : undefined);
const ndc = createRequire(`${process.env.NDC_ROOT ?? process.cwd()}/`)("node-datachannel/polyfill");
globalThis.RTCPeerConnection = ndc.RTCPeerConnection;
globalThis.RTCSessionDescription = ndc.RTCSessionDescription;
globalThis.RTCIceCandidate = ndc.RTCIceCandidate;

const hp2p = require(`${pkgDir}/hp2p.js`);
const log = (e) => console.log(`[browser] ${e}`);
const webrtc = !flag("--no-webrtc");
let s;
let secs;
if (mode === "join") {
  s = await hp2p.join(worker, args[3], log, webrtc);
  secs = Number(args[4] ?? 15);
} else if (mode === "host") {
  s = await hp2p.host(worker, (code) => console.log(`CODE ${code}`), log, webrtc);
  secs = Number(args[3] ?? 15);
} else if (mode === "connect") {
  s = await hp2p.reconnect("", readFileSync(args[3], "utf8"), log, webrtc);
  secs = Number(args[4] ?? 15);
} else {
  console.error("usage: see the top of this file");
  process.exit(2);
}
if (opt("--save")) writeFileSync(opt("--save"), s.pair_record());
s.serve(
  (m) => console.log(`CHAT ${m}`),
  (f) => f.done && console.log(`FILE ${f.name} ${f.received}/${f.size} bytes ${f.error ?? `in ${Math.round(f.ms)} ms`}`),
);
if (opt("--send-mb")) {
  const mb = Number(opt("--send-mb"));
  const data = new Uint8Array(mb << 20);
  for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
  let last = 0;
  const ms = await s.send_file(`test-${mb}MB.bin`, data, (n) => (last = n));
  console.log(`SENT ${mb} MB in ${Math.round(ms)} ms (${((mb * 8) / (ms / 1000)).toFixed(0)} Mbit/s) over ${s.route()}, last progress ${last}`);
}
await s.chat(`hello from the ${s.role()} side`);
const t0 = Date.now();
let n = 0;
let failed = 0;
while (Date.now() - t0 < secs * 1000) {
  try {
    const ms = await s.ping();
    if (flag("--trace")) console.log(`TRACE ${Date.now() - t0} ${ms.toFixed(1)} ${s.route()} ${s.state()}`);
    if (n % 8 === 0) console.log(`[browser] ping ${n}: ${ms.toFixed(1)} ms, route ${s.route()}`);
  } catch (e) {
    failed++;
    console.log(`[browser] ping ${n} failed: ${e}`);
  }
  n++;
  await new Promise((r) => setTimeout(r, 250));
}
console.log(`RESULT pings=${n} failed=${failed} route=${s.route()} report=${s.report_json()}`);
await s.close();
process.exit(failed ? 1 : 0);

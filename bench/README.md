# Network test bench

Runs the route grid across simulated networks (Linux network namespaces) and collects each side's connection report.

- Root namespace is the "internet" (203.0.113.0/24): the Worker, coturn (stand-in for Cloudflare TURN) and `strict-proxy.py` (refuses CONNECT and WebSocket upgrades) on 203.0.113.1.
- Each client sits behind its own Linux NAT router namespace. Profiles: `open` (or `cone`), `full`, `symmetric`, `udp-blocked` (or `no-udp`), `tcp-only`, `proxy-only`. `net.sh cut on|off` drops the direct way between the two routers. The pass/fail NAT tests built on this network are in `test/nat`.

Needs root, `iproute2`, `iptables`, `conntrack`, `coturn`, the release `hp2p-node`, `scripts/build-web.sh --node`, and `node-datachannel` installed somewhere (`NDC_ROOT`).

```sh
sudo bash bench/net.sh up
turnserver -c bench/turnserver.conf &
python3 bench/strict-proxy.py &
# worker/.dev.vars:
# ICE_SERVERS=[{"urls":["stun:203.0.113.1:3478"]},{"urls":["turn:203.0.113.1:3478?transport=udp","turn:203.0.113.1:3478?transport=tcp"],"username":"hp2p","credential":"hp2p-bench"}]
(cd worker && npx wrangler dev --port 8787 --ip 0.0.0.0) &
sudo NDC_ROOT=<dir> SECS=22 bash bench/grid.sh      # ONLY=<scenario> runs one
sudo bash bench/net.sh down
```

Results go to `bench/results/` (`RESULTS.md`, logs, the Worker's `telemetry.json`).

## Results (Dec 11, 2026)

Joiner's report; "browser" rows run the wasm build in Node (node-datachannel) against a native host. Every run kept pinging with no failures.

| scenario | started on | ended on | first byte | upgrade | notes |
|---|---|---|---|---|---|
| open NAT | relay WS | WebRTC | 229 ms | 3.2 s | iroh direct failed |
| symmetric NAT | relay WS | WebRTC | 226 ms | 6.9 s | |
| UDP blocked | relay WS | relay WS | 232 ms | - | STUN and TURN blocked |
| TCP to Worker only | relay WS | relay WS | 227 ms | - | |
| strict proxy | relay polling | relay polling | 3.1 s | - | pairing polled too |
| WebRTC off | relay WS | relay WS | 235 ms | - | iroh direct failed |
| browser, open NAT | relay WS | WebRTC direct | 280 ms | 2.7 s | srflx to srflx |
| browser, symmetric NAT | relay WS | WebRTC via TURN | 278 ms | 5.9 s | |
| browser, UDP blocked | relay WS | relay WS | 276 ms | - | |

## What it showed

- iroh's direct UDP never connects across NAT: it learns its public address from the relay (QAD), which the Worker relay doesn't offer.
- webrtc-rs (native) takes about 2 s per ICE/DTLS/SCTP step, skips TURN over TCP, and its stats don't say which pair is used, so native reports `webrtc-direct: unknown`.
- Neither WebRTC stack here got a TURN-over-TCP candidate, so UDP-blocked networks stay on the Worker relay. Check TURN over TLS 443 in a real browser.
- Linux NAT routers must drop unsolicited WAN packets (`net.sh` does), or hole punching breaks in a way home routers don't.

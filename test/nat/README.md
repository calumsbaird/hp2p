# NAT tests

`sudo python3 test/nat/nat.py` checks which path a session ends up on behind each kind of NAT, and how fast it recovers when its direct path is cut and comes back. Ported from youros (`your.os/e2e/nat` and `spikes/mesh-transport`) onto the bench network in `bench/net.sh`: two clients, each in a network namespace behind its own Linux NAT router, on a fake internet (203.0.113.0/24) with the Worker (`wrangler dev`) and coturn as STUN and TURN. Nothing reaches the real internet. The clients' `stun.cloudflare.com` is coturn, through `/etc/netns/<ns>/hosts`.

Pairing happens once per kind of client. Each test then reconnects from the saved pairing, with the binary `hp2p-node` as host on side a, and the joiner on side b printing a `TRACE` line per ping (`--trace`).

## The matrix

| host (a) | joiner (b) | expected |
|---|---|---|
| cone | cone | direct |
| full cone | symmetric | direct |
| cone | symmetric | TURN |
| symmetric | symmetric | TURN |
| cone | no UDP | TURN over TCP (installed app), Worker relay (browser stand-in) |

`cone` is Linux's MASQUERADE: it keeps the port, and lets in only replies from where the client has sent (port-restricted). `full` also forwards anything arriving on the WAN to the client. `symmetric` uses a new port for each destination (`--random-fully`). `no-udp` drops UDP. "Direct" means connected within 30 s and still direct at the end. The other rows must stay where they are, with every ping answered. youros expects its relay where hp2p expects TURN, because youros has no TURN.

## The cut

`net.sh cut on` drops UDP between the two routers' WAN addresses, so the direct path dies and the Worker and TURN stay up.

- **open**: the session goes direct, then the direct way is cut for 15 s. Pings may wait at most 8 s after the cut. The session must be direct again within 15 s of the way coming back.
- **blocked**: the way is cut before the session starts and comes back 12 s after the first ping. The session must be direct within 15 s.

Both run for the binary and for the browser build (wasm in Node with node-datachannel, as in `bench/`).

## Results (Dec 12, 2026)

| test | before | after |
|---|---|---|
| binary: longest ping wait after the cut | about 20 s | 5.1 s |
| binary: direct again after the cut (open) | not within 45 s | 4.6–10.5 s |
| binary: direct again (blocked from the start) | 17.6 s | 2.7 s |
| browser: longest ping wait after the cut | not measured | 4.1–4.4 s |
| browser: direct again after the cut (open) | not within 45 s (stuck on the relay) | 3.5–4.3 s |
| browser: direct again (blocked) | not measured | 4.2–14.9 s |

For comparison, youros's own pipe recovered in 1.7 s (open) and 0.02 s (blocked), and failed over in 3 s. Stock iroh took 38–51 s and 15 s.

The spread is where the way comes back within the retry schedule: iroh's hole-punch checks run 5, 10, 20 s apart after a direct path is lost, and a browser on TURN probes for a direct pair 5, 10, 20 and 30 s after TURN took over, each probe given 8 s.

## Run it

Needs root, `iproute2`, `iptables`, `conntrack`, `coturn`, Node 22 with `npm install` done in `worker/`, and `cargo build --release --bin hp2p-node`. The browser tests also need `scripts/build-web.sh --node` and `NDC_ROOT` pointing at a directory where `npm install node-datachannel` was run. Without those, they're skipped.

```sh
sudo NDC_ROOT=<dir> python3 test/nat/nat.py          # every test, about 10 minutes
sudo python3 test/nat/nat.py cut binary               # tests whose names contain every word given
```

Logs, saved pairings and `results.txt` go to `test/nat/out/`.

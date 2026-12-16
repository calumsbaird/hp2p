# Intent

Connect any two endpoints, binary or browser, by the fastest path that works, end to end encrypted whatever the path.

## Goals

1. **Connects from anywhere.** Home, mobile data, office, hotel, HTTPS-only networks.
2. **Takes the best path.** Same LAN, then direct, then hole punched, then relayed.
3. **Nobody in the middle can read it.** Relays and servers see only ciphertext and metadata.
4. **Anyone can run it.** On your own domain, with or without Cloudflare.
5. **Shows what the network allowed.** Each session reports which routes worked and why others didn't.

## Constraints

- Every pairing: binary to binary, binary to browser, browser to browser.
- The browser side is a plain web page.
- Third parties only for setup, encrypted relay and debugging.

## Key decisions

- **Start at once, upgrade quietly.** Every session starts through a Worker over HTTPS on 443, then moves to a faster path with no pause.
- **Cloudflare Worker and Durable Object** manage connections by default; a self-hosted equivalent can replace them.
- **Cloudflare TURN** is the default relay; your own relay is an option.
- **Built on iroh**, adding the Worker relay, WebRTC and HTTPS polling as iroh transports.
- **Pair with a short code or one-time link, or a security key you carry**, then pin keys. No accounts.
- **Pair a device once for all your devices.** A group's roots (a key file, or security keys) sign its members with hybrid Ed25519 + ML-DSA-65; sessions stay pairwise.

## Project split

- **HP2P is a standalone service** with its own Worker, usable alone and for demos. Each deployment sets its own rate limits; a shared public instance keeps them tight.
- **It ships libraries, not a shared instance.** A Rust crate, the same crate compiled to WebAssembly for browsers, and a Worker template. Other projects, such as a remote browser, import them and deploy their own Worker.
- **Rust first.** Browser code is the Rust crate compiled to WebAssembly, with only a thin JavaScript layer.

## Status

Where each goal and constraint stands. **Built** means it works and a test in this repository checks it; **partial** says what is missing; **planned** is in [ROADMAP.md](ROADMAP.md). Change this table in the same pull request that changes the answer.

| Goal or constraint | Status | What shows it |
|---|---|---|
| Connects from anywhere | Built | Relay on 443 over WebSocket or HTTPS polling, TURN over UDP, TCP and TLS, the system CA and proxies on company networks. `test/nat` runs each kind of NAT. |
| Takes the best path | Built | Relay first, then LAN, direct, hole punched or TURN, moved under a live session. `test/nat` checks the path and how fast direct comes back. |
| Nobody in the middle can read it | Built | QUIC with TLS 1.3 and X25519MLKEM768 only, SPAKE2 pairing, pinned keys, groups signed with Ed25519 + ML-DSA-65. `cargo test -p hp2p --lib`, `test/group-e2e.mjs`. |
| Anyone can run it | Partial | The Worker template deploys to any Cloudflare account and domain. There is no equivalent yet for running it without Cloudflare. |
| Shows what the network allowed | Built | The Connection page (routes, NAT type, TURN check, sequence), connection reports and `hp2p doctor`. |
| Every pairing: binary and browser, either end | Partial | All three work. Binary to binary and binary to browser are tested (`test/nat` runs the browser build in Node; `test/group-e2e.mjs` in Chromium). Browser to browser is checked by hand only. |
| The browser side is a plain web page | Built | No install; the page has a strict Content Security Policy. |
| Third parties only for setup, relay and debugging | Built | The Worker and TURN see ciphertext and metadata only. |
| Binaries for every desktop | Partial | Linux builds (x86_64, aarch64) install with one line; macOS and Windows build from source only. |
| Mesh through group members | Planned | [ROADMAP.md](ROADMAP.md). |

## Open questions

- How long an invite lasts, and whether a new device needs approval on an existing one.
- Whether email invites are worth the risk of a compromised inbox.
- How much of iroh's custom transport API will stay stable.

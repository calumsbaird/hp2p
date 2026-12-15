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

- **HP2P is a standalone service** with its own Worker and tight rate limits, usable alone and for demos.
- **It ships libraries, not a shared instance.** A Rust crate, the same crate compiled to WebAssembly for browsers, and a Worker template. Other projects, such as a remote browser, import them and deploy their own Worker.
- **Rust first.** Browser code is the Rust crate compiled to WebAssembly, with only a thin JavaScript layer.

## Open questions

- How long an invite lasts, and whether a new device needs approval on an existing one.
- Whether email invites are worth the risk of a compromised inbox.
- How much of iroh's custom transport API will stay stable.

# Happy 2P Eyeballs (HP2P)

Peer to peer connections between any two endpoints, binary or browser, by the fastest path that works.

> **Status: early.** Design notes only. Code comes next.

Like [Happy Eyeballs](https://www.rfc-editor.org/rfc/rfc8305), HP2P races every route it can and keeps the winner. Unlike it, the race carries on after the session starts, so a connection that began on a relay moves to a faster path as soon as one opens.

## What it does

- **Every pairing.** Binary to binary, binary to browser, and browser to browser. The browser side is a plain web page, with nothing to install.
- **Starts at once.** Every session starts through a connection manager on your own domain (a Cloudflare Worker and Durable Object by default) over HTTPS on port 443, which gets through almost any network.
- **Upgrades quietly.** It then tries same LAN, direct, hole punched and relayed paths together, and moves the live session to the best one without a pause.
- **Falls back to TURN.** When no direct path works, it relays through TURN (Cloudflare TURN by default, or your own).
- **End to end encrypted on every path.** Relays, tunnels and the connection manager see only ciphertext and metadata.
- **Pair with a short code or a link.** Devices pair once with a short code, a one-time link or a QR code, then pin each other's keys. No accounts.
- **Built on iroh.** iroh's QUIC connections carry every session. HP2P adds the Worker relay, a WebRTC transport for browsers and HTTPS polling for strict proxies as iroh transports.
- **Self-hostable.** Works on your own domain, with or without Cloudflare.

## Intent

See [INTENT.md](INTENT.md).

## Licence

Not chosen yet. See [LICENSE](LICENSE).

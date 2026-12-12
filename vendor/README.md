# Vendored iroh

`iroh/` is iroh 1.7.0 from crates.io (MIT OR Apache-2.0) with one patch, `iroh-live-custom-path.patch`:

- opens custom-transport paths that are learned on a live connection (stock 1.7.0 only opens paths when a connection starts, so a session that began on the relay could never move to WebRTC);
- adds `Endpoint::add_remote_addrs`.

A second patch, `iroh-hp2p-idle-keepalive.patch`, lets HP2P's relay (a Cloudflare Durable Object that sleeps between messages) rest while a session is idle:

- the relay path is pinged every 50 s instead of every 5 s (direct paths keep 5 s), and its idle timeout matches HP2P's 120 s session grace;
- the relay protocol's own ping goes every 45 s instead of 15 s, with the 15 s send timeout kept separate.

HP2P uses iroh's `unstable-custom-transports` feature, which isn't covered by semver, so the version is pinned. The patch is meant to go upstream.

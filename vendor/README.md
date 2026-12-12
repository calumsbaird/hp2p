# Vendored iroh

`iroh/` is iroh 1.7.0 from crates.io (MIT OR Apache-2.0) with one patch, `iroh-live-custom-path.patch`:

- opens custom-transport paths that are learned on a live connection (stock 1.7.0 only opens paths when a connection starts, so a session that began on the relay could never move to WebRTC);
- adds `Endpoint::add_remote_addrs`.

A second patch, `iroh-hp2p-idle-keepalive.patch`, lets HP2P's relay (a Cloudflare Durable Object that sleeps between messages) rest while a session is idle:

- the relay path is pinged every 50 s instead of every 5 s (direct paths keep 5 s), and its idle timeout matches HP2P's 120 s session grace;
- the relay protocol's own ping goes every 45 s instead of 15 s, with the 15 s send timeout kept separate.

A third, `iroh-hp2p-fast-recovery.patch` (applied after the other two), gets a session back onto a direct path within seconds of the network allowing it, where stock iroh took up to a minute (found by `test/nat`, the "cut" tests):

- upgrade checks (hole punching again) back off from 5 s to iroh's 60 s, and start again at 5 s when an IP path is lost, instead of running every 60 s;
- a custom-transport address given again while it isn't open on a connection is opened again, so a WebRTC channel made after its path was abandoned carries the session (its address never changes, so stock iroh, and the first patch, skipped it as known);
- `endpoint::transports::treat_custom_transport_as_relay(id)` gives a custom transport's paths the relay's slow keep-alive and long idle timeout. HP2P marks its HTTPS polling with it, since HP2P sets a fast keep-alive (1 s) and short idle timeout (4 s) on every other path.

HP2P uses iroh's `unstable-custom-transports` feature, which isn't covered by semver, so the version is pinned. The patch is meant to go upstream.

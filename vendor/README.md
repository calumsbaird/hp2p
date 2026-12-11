# Vendored iroh

`iroh/` is iroh 1.7.0 from crates.io (MIT OR Apache-2.0) with one patch, `iroh-live-custom-path.patch`:

- opens custom-transport paths that are learned on a live connection (stock 1.7.0 only opens paths when a connection starts, so a session that began on the relay could never move to WebRTC);
- adds `Endpoint::add_remote_addrs`.

HP2P uses iroh's `unstable-custom-transports` feature, which isn't covered by semver, so the version is pinned. The patch is meant to go upstream.

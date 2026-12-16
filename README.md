# Happy 2P Eyeballs (HP2P)

Connect any two devices over the internet, whatever network each one is on, end-to-end encrypted with a short PAKE pairing code. Binary or browser, on either end.

> **Status: early.** A public instance runs at https://hp2p.csbaird.com, and the Linux builds below use it. The API, wire format and saved pairings can still change between commits.

Like [Happy Eyeballs](https://www.rfc-editor.org/rfc/rfc8305), HP2P races every route it can and keeps the winner. Unlike it, the race carries on after the session starts, so a connection that began on a relay moves to a faster path as soon as one opens.

## What it does

- **Every pairing.** Binary to binary, binary to browser, and browser to browser. The browser side is a plain web page, with nothing to install.
- **Starts at once.** Every session starts through a connection manager on your own domain (a Cloudflare Worker and Durable Object by default) over HTTPS on port 443, which gets through almost any network.
- **Upgrades quietly.** It then tries same LAN, direct, hole punched and relayed paths together, and moves the live session to the best one without a pause.
- **Falls back to TURN.** When no direct path works, it relays through TURN (Cloudflare TURN by default, or your own).
- **End to end encrypted on every path, with post-quantum key exchange.** Relays, tunnels and the connection manager see only ciphertext and metadata. See [Post-quantum key exchange](#post-quantum-key-exchange).
- **Pair with a short code or a link.** Devices pair once with a short code, a one-time link or a QR code, then pin each other's keys. No accounts.
- **Built on iroh.** iroh's QUIC connections carry every session. HP2P adds the Worker relay, a WebRTC transport for browsers and HTTPS polling for strict proxies as iroh transports.
- **Self-hostable.** Works on your own domain, with or without Cloudflare.

## The hp2p command

`hp2p` is one binary that is both a background daemon and its client, like Tailscale or Syncthing. The daemon keeps every paired device's pinned keys and a warm connection to each, so the move from the relay to a direct path happens once. Each command opens a new stream on that connection.

Install it on Linux (static x86_64 and aarch64 builds of each change to main; the download's SHA-256 is checked):

```sh
curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh
curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh -s -- pair            # also start it and show a code
curl -fsSL https://dl.hp2p.csbaird.com/hp2p/install.sh | sh -s -- pair CODE       # also start it and join
```

It installs to `~/.local/bin` (set `HP2P_INSTALL_DIR` to change that). `HP2P_VERSION=<commit>` installs the build of one commit, by its first 12 characters, and `hp2p --version` shows which commit you have. Or build it from source with `cargo install --git https://github.com/calumsbaird/hp2p hp2p --bin hp2p`.

```sh
hp2p                          # start with the settings from last time, and show what's connected
hp2p pair --name laptop       # a QR code, a link and a 4-word code (one device, 10 minutes);
                              # on the other device: hp2p pair CODE (or the link)
hp2p invite --uses 3 --expires 7d   # 6 words and a link to write down or send; devices pair while hp2p runs here
hp2p invites                  # this device's invites; hp2p revoke ID withdraws one
hp2p key enroll --name home   # with a YubiKey: touch it here once; any device you touch it on
                              # later can reach this one, with no code (needs fido2-tools)
hp2p key connect              # touch the key and pair with the key's other devices
hp2p group                    # this device's group: pair a device once and all of them trust it
hp2p group add-key            # add a YubiKey as a root of the group (it can sign devices in)
hp2p group retire file        # retire the key file, so only your security keys can sign
hp2p group revoke phone       # cut a device off from every device in the group
hp2p pair --group work        # optional: a separate group (default if no flag)
hp2p allow laptop 'rb/*'      # which protocols a paired device may use here (all by default)
hp2p status                   # paired devices, the route each one uses, and why
hp2p unpair laptop            # forget a paired device
hp2p doctor                   # check this device's connection and say what to fix
hp2p install-service          # start hp2p at login (systemd user service)
hp2p send laptop notes.pdf    # lands in the other device's inbox
hp2p recv --dir ~/Downloads   # follow incoming files (and change where they go)
hp2p forward 9222             # let paired devices reach 127.0.0.1:9222 here
hp2p open desktop 9222        # on the other device: 127.0.0.1:9222 now reaches it
hp2p up --worker URL          # use your own Worker (remembered; or set HP2P_WORKER)
```

Any command starts hp2p if it isn't running. A paired device that drops off reconnects by itself, and one that comes back on a new connection (a reloaded page, a restarted app) is taken over at once. A browser can pair with a daemon too: open the invite link `hp2p pair` prints. Pairings live in `~/.local/share/hp2p` (or `$HP2P_HOME`) and hold private keys, so they are readable by you only.

`hp2p-node` is the older one-shot tool that the tests and the network bench use.

## Pairing, invites and what the Worker can do

- **Codes** are a public number and secret words: `482-maple-otter-tiger-pearl` (32 bits) to pair now, and six words (48 bits) for an invite. The words are the password for SPAKE2, which runs end to end through the Worker, so the Worker gets no more than one guess per try. Only a wrong code counts as a guess; after 3, the device that made the code answers less and less often (30 s, doubling, up to once an hour), so guessing can't break it and can't be used to take it away.
- **Links and QR codes** carry a 128-bit secret in the `#` fragment instead, which never reaches a server.
- **Invites** (`hp2p invite`, or **Make an invite** on the page) last up to 30 days for any number of devices. The inviting device keeps a lobby open on the Worker (a hibernating WebSocket, or HTTPS polling) and pairs each device that knocks, with nobody at it. Knocks are capped at 30 an hour per invite.
- **Security keys** (a YubiKey, or any FIDO2 key with `hmac-secret`) are the other way in: from any computer, touch the key and reach every device you enrolled with it. See [Security keys](#security-keys).
- **Device groups** mean you pair a new device once, with any device of yours, and every device in the group trusts it. Codes, invites and security keys are all front doors to the group. See [Device groups](#device-groups).
- **Rooms are created only by a completed pairing.** Both sides report the room and each other's endpoint ids to the mailbox, which creates the room for exactly those two. The relay and TURN credentials serve only them, and a room nobody has used for 90 days is deleted. Rooms from before this keep the members they had.
- **Post-quantum only.** Sessions offer only X25519MLKEM768, so there's no classical fallback to downgrade to.
- **In the browser**, saved pairings and invites are encrypted (AES-GCM) under a non-extractable WebCrypto key kept in IndexedDB, and the page has a strict Content Security Policy (`worker/public/_headers`). A browser without IndexedDB or WebCrypto keeps them unencrypted, as before, and the page says so.

## Security keys

Carry one thing, a YubiKey, and reach your devices from any computer: in a browser on the Worker's page (**Use my security key**), or with `hp2p key connect`. Codes and invites still work as before.

1. **Once per key:** **Set up a key** on the page, or `hp2p key setup`. This makes a discoverable FIDO2 credential with the `hmac-secret` extension (WebAuthn's `prf`) for the deployment's relying party, and needs the key's PIN.
2. **Once per device you want to reach:** `hp2p key enroll --name home` (PIN, then a touch). The device keeps the key's secret in its state directory, as it keeps pairing keys, and holds a lobby open on the Worker.
3. **From anywhere:** touch the key. The page (or `hp2p key connect`) lists the enrolled devices and pairs with the one you pick. A browser visit isn't saved unless you tick *Keep these pairings*, and the device forgets it ten minutes after it ends.

How it works, and why the Worker doesn't have to be trusted:

- The key's PRF turns a fixed input (`hp2p identity v1`) into 32 bytes that are the same in every browser and in the CLI, for that credential, and only come out after the PIN and a touch. User verification is required everywhere, because a key gives a different secret without it.
- From those bytes (HKDF-SHA256): a **token** whose SHA-256 is the group's public id, so only key holders can list the group's devices or knock; a **SPAKE2 password** per device (256 bits of secret, bound to the group and the device id); and a **name key** that seals device names before the Worker keeps them.
- A knock gets a fresh pairing mailbox and runs the same SPAKE2 as a code, so the result is an ordinary pairing: pinned keys, a minted room, post-quantum QUIC. The Worker sees the token, never the password, so it can't pair with a device or sit between two.
- Anyone who has had the secret (a device you enrolled, a computer you touched the key on) can pair with your enrolled devices. Touch the key only where you'd type a pairing code. To revoke one device alone, use a [device group](#device-groups) with the key as a root; here, `hp2p key leave` on a device takes it out of the key's list, and `hp2p unpair` ends pairings already made.
- The relying party comes from the Worker's `KEY_RP_ID` (default: its own host name). Set it to a parent domain (`example.com`) so every site under it (the HP2P page, a remote browser's client) uses the same credential.
- The CLI talks to the key through libfido2's tools (`sudo apt install fido2-tools`, `brew install libfido2`). Browsers: Chrome and Edge on desktop and Android, and recent Firefox, return PRF values from security keys; Safari's support for security keys (as opposed to passkeys) is new and has been reported to return wrong values, so check before relying on it there.

## Device groups

Pair a new device once, with any device you have, and every device in your group trusts it, with no more pairing. Revoke one and every device drops it. Sessions stay pairwise: each connection is still its own post-quantum session between two devices. A group only changes who a device is willing to trust.

- **No extra steps.** The first time an installed app pairs with a device that has no group, one of the two quietly makes a group, with a **key file** (`roots/` in its state directory) as its root, and signs both in. Every device paired with a member after that is signed in by a member that holds a root, gets the group, and connects to the other members by itself. `hp2p group off` keeps a device out of groups; pairing then works exactly as before. Browsers join groups but never make one or hold a key file.
- **Roots** sign devices in. A root is a hybrid key, **Ed25519 and ML-DSA-65** (FIPS 204), and both signatures must verify, so a quantum computer later can't forge a member. A root comes from 32 secret bytes: the key file, or a **security key**'s PRF (the same touch as [Security keys](#security-keys)). A YubiKey can't sign ML-DSA, so the device you touch it on derives the root, signs and forgets it.
- **Several roots, and retiring one.** `hp2p group add-key` adds a YubiKey (run it again for a backup key). `hp2p group retire file` retires the key file so only your security keys can sign: the retiring root re-signs every member the key file had signed, so nobody drops out. Changing the root list is signed by a root that's on it already, and each device checks the chain for itself.
- **Members.** A member's cert names its group key, the iroh key it connects to other members with, so the QUIC handshake proves who it is. A member paired with a device that holds no root joins *pending*: touch a security key that is a root on it (**Sign in with my security key** on the page, or `hp2p group admit me`), or run `hp2p group admit NAME` on a device with a root.
- **Revocation.** `hp2p group revoke NAME` signs a revocation. Members swap what they know on every connection, and pass news on to the members they're connected to, so a revoked device is dropped everywhere within a moment, its pairings by code included. Revocations only grow, so any two members merge theirs without conflict, and one signed by a root that has since retired still stands.
- **Long offline spells.** A cert doesn't expire, so a device can come back after months and connect at once. It picks up the newest root list and revocations from the first member it reaches, or from the copy on the Worker. Everything in that copy is signed by the group's roots, so the Worker can't forge it, only hold it back; a device that stays offline learns of a revocation once it's back, while the others refuse the revoked device at once.
- **Finding each other.** Members keep a lobby on the Worker under a token from the group secret, the same lobby as security keys, and connect by knocking on it: SPAKE2 on the group secret, then the cert check. The token keeps strangers off the list; the cert check decides. A revoked device still has the group secret, so it can see the group's (sealed) device list and knock, but every member refuses it.
- **What's on disk:** `group.json` (the group secret, this device's group key and the signed state), `member.key`, and `roots/*.key` for key files, all 0600. In a browser the group is kept in the encrypted vault with the pairings.
- **More than one group (optional).** Everything above is the *default* group, and needs no names. `--group NAME` on `hp2p pair`, `hp2p invite` and any `hp2p group` command works with a group of its own instead: say, `work` apart from your own devices. Pair with the same `--group NAME` on both devices. Each named group has its own group key, roots and lobby (`groups/NAME/` in the state directory), and a revocation in one never touches another. `hp2p group list` names them; `hp2p group leave --group NAME` removes one. Browsers keep to the default group.
- **Limits.** A root list that forks (two roots changing it at the same time, from devices that hadn't heard of each other's change) keeps the first one each device saw. A key file that has been copied can still sign until it's retired. Grants per device are left to the apps built on hp2p.

`test/group-e2e.mjs` runs it end to end: two daemons and Chromium with a virtual security key, through making the group, adding the key, retiring the key file, signing the browser in, connecting with no code and revoking. `test/group-names-e2e.mjs` runs a named group beside the default one, with three daemons.

## Build on the core

Apps build on `hp2p::Node` (the same in a binary and, compiled to WebAssembly, in a browser). It keeps every paired device connected, reconnecting by itself, and routes streams and datagrams to the app by protocol name. Every protocol shares the pairing's one connection, so all of them move to a direct path together.

```rust
let node = hp2p::Node::new(hp2p::Options::new(""));   // "": each pairing's own Worker
let mut views = node.handle("rb/view/1");             // streams the peer opens for this protocol
let mut video = node.datagrams("rb/video/1");         // unreliable, never retransmitted
node.add("laptop", saved_record);                     // or add_session(name, session) right after pairing
let (send, recv) = node.open("laptop", "rb/view/1").await?;
node.send_datagram("laptop", "rb/video/1", &frame)?;
let mut events = node.subscribe();                    // connected, disconnected, route changes, records to save
```

Saving pairings is the app's job: `NodeEvent::Record` says when one changed. A handler only gets streams from peers whose pairing grants its protocol (`PairRecord::grants`, all by default; `node.set_grants(name, Some(vec!["rb/*".into()]))`). The `hp2p` command is a Node plus its own protocols (ping, chat, files, ports). `HP2P_TEST_WORKER=http://127.0.0.1:8787 cargo test -p hp2p --lib node` checks named streams, datagrams and a reconnect against a local Worker.

## Try it locally

Needs Rust, Node 22, `rustup target add wasm32-unknown-unknown` and `cargo install wasm-bindgen-cli --version 0.2.130`.

```sh
scripts/build-web.sh                  # Rust -> WebAssembly into worker/public/pkg
(cd site && npm ci && npm run build)  # only after changing site/, INTENT.md or ROADMAP.md
cd worker && npm install && npm run dev   # Worker + demo page on http://127.0.0.1:8787
```

Then, in another terminal:

```sh
cargo run --release --bin hp2p-node -- host --save home.json   # prints a code, a link and waits
```

Open the link (or type the code at http://127.0.0.1:8787) to pair a browser with it, or pair a second binary with `hp2p-node join CODE --save laptop.json`. Two browser tabs can pair with each other too. The page shows the route (relay first, then WebRTC or direct UDP), live pings, chat, and the connection report.

To reconnect later with no code: `hp2p-node connect home.json` on one side, and **Reconnect** on the page (or `hp2p-node connect laptop.json`) on the other. Each side pinned the other's key at pairing.

`npm run dev` runs the Worker as shipped, with telemetry off. The Worker tests turn it on and read it the way a dashboard would (a few seconds):

```sh
cd worker
npm run dev:test &     # the Worker with telemetry on, :8787
npm run reader:test &  # test/reader: reads telemetry by script name, :8790
npm test
```

### Before merging

`scripts/check.sh` is the gate, run locally; CI runs only a cheap subset. It runs the Rust library tests, the Worker tests against its own `wrangler dev`, the download server tests, and the site build when the site changed (about 15 seconds once built). `scripts/check.sh nat` adds the NAT suite (network namespaces, needs sudo; `nat cut` runs only the tests named with "cut"); run it for any change to how sessions connect. `scripts/check.sh setup` installs what that needs on Debian or Ubuntu. GitHub runs the NAT suite nightly, as a backstop.

## Layout

- `crates/hp2p`: the library (sessions, pairing, WebRTC and HTTPS-polling transports for iroh, connection reports) and `hp2p-node`. The same crate compiles to WebAssembly for browsers; `src/wasm_api.rs` is the JavaScript API.
- `worker`: the connection manager as a Cloudflare Worker template: pairing mailboxes, an iroh relay per room (WebSocket and HTTPS polling), ICE servers, rate limits, telemetry, and the demo page. Import it from your own Worker or deploy it as is; account, limits and TURN credentials come from your config and secrets.
- `site`: the page's HTML (Overview, Docs, Status), built with Astro into `worker/public` and committed. The page's scripts and styles are hand-written in `worker/public`; nothing is inline, because its Content Security Policy would block it. The Status page is `INTENT.md` and `ROADMAP.md`.
- `dist`: the download server for Linux builds (see Builds below).
- `vendor/iroh`: iroh 1.7.0 with a small patch. See `vendor/README.md`.
- `test`: Worker tests are in `worker/test`; `test/browser-in-node.mjs` runs the browser build in Node with a WebRTC polyfill; `test/key-e2e.mjs` pairs Chromium (with a virtual security key) and a daemon through a key.

## Run your own instance

Import the Worker from your own Worker rather than copying it:

```sh
npm install github:calumsbaird/hp2p#<commit>
```

```ts
// src/index.ts
export { default, Room, Mailbox, Telemetry } from "hp2p/worker";
```

Your `wrangler.jsonc` needs, as in `worker/wrangler.jsonc`: the `ROOM` and `MAILBOX` Durable Objects (SQLite, with `Telemetry` declared in the migration), the five `RL_*` rate limiters, `"assets": { "directory": "./node_modules/hp2p/worker/public", "binding": "ASSETS" }` for the demo page, and the vars `RELAY_DAILY_MB` and `TURN_KEY_ID` (empty for STUN only). Turn on `"observability": { "enabled": true }` so Workers Logs keeps the Worker's exceptions. Secret: `TURN_API_TOKEN` if you use Cloudflare TURN. The built browser package is committed in `worker/public/pkg`; rebuild it with `scripts/build-web.sh` after changing the crate.

## Post-quantum key exchange

Every HP2P session is one iroh QUIC connection, whichever path carries it: the Worker relay, HTTPS polling, WebRTC or direct UDP. Its TLS 1.3 handshake offers only the hybrid key exchange X25519MLKEM768 (X25519 plus ML-KEM-768), in the binaries and in the browser library alike, so two current builds agree on it. The session keys then stay safe even if X25519 is broken later, for example by recording traffic now and decrypting it with a quantum computer.

What it doesn't change:

- **Identities stay Ed25519.** Each device is still identified and authenticated by its Ed25519 key, so pairings and saved records keep working. An attacker with a quantum computer *at connection time* could still impersonate a device; recorded traffic stays private. What lasts in a [device group](#device-groups), its root list, member certs and revocations, is signed with Ed25519 and ML-DSA-65 together, so a forgery needs both broken.
- **Pairing codes use SPAKE2** (classical) to swap those Ed25519 keys once. Nothing sent later is encrypted with it.
- **WebRTC's own DTLS layer** is the browser's and stays classical, but it only wraps the QUIC packets, which are already encrypted end to end as above.
- **No classical fallback.** Current builds offer X25519MLKEM768 and nothing else, so a session is never downgraded. A build from before the hybrid was offered can't connect to a current one: update it.

`hp2p status`, `hp2p-node` and the connection report show which exchange a session used (`key exchange X25519MLKEM768`), and telemetry counts them when it's on.

## Company networks and proxies

- **HTTP proxies.** The CLI sends everything for the Worker through `--proxy URL`, or else `HTTPS_PROXY` (then `ALL_PROXY`), unless `NO_PROXY` names the Worker's host. `http://user:pass@proxy:3128` sends Basic credentials. NTLM, Kerberos and PAC files aren't supported: point hp2p at a local helper such as `px` or `cntlm`. A browser uses its own proxy settings, PAC and sign-in included.
- **Proxies that inspect TLS** sign with the company's own root certificate. The CLI trusts the system certificate store (and `SSL_CERT_FILE`), so it keeps the relay WebSocket; a browser trusts whatever the machine trusts. The proxy sees only the session's QUIC ciphertext either way: sessions are end to end encrypted inside it, and pairing is SPAKE2, so a proxy that tampers makes pairing fail.
- **Proxies that break WebSockets** get HTTPS polling, for pairing and for the session.
- **UDP blocked.** Sessions start on the Worker relay, then try TURN over TCP (ports 80 and 3478); browsers also use TURN over TLS on 443. The CLI's WebRTC library doesn't do TURN over TLS yet, so where only 443 gets out it stays on the Worker relay.
- **IPv6.** Installed apps offer their IPv6 addresses for direct paths (iroh and WebRTC), and browsers do already.

## Telemetry and error reports (optional)

The Worker keeps no telemetry and serves no admin pages out of the box. Clients still send their connection and error reports, and a Worker without telemetry accepts and drops them.

To keep them, bind the `Telemetry` Durable Object in your HP2P Worker's config:

```jsonc
{ "name": "TELEMETRY", "class_name": "Telemetry" }   // in durable_objects.bindings
```

It then records connection reports, relay sessions, pairing outcomes, rate limit hits and error reports, metadata only, for 30 days. Nothing in the HP2P Worker reads it back. Read it from your own dashboard Worker, behind your own sign-in, by binding the same class by script name and calling it over RPC:

```jsonc
// your dashboard's wrangler.jsonc
"durable_objects": { "bindings": [
  { "name": "HP2P_TELEMETRY", "class_name": "Telemetry", "script_name": "<your HP2P Worker's name>" }
] }
```

```ts
import type { TelemetryReader } from "hp2p/worker/telemetry";
const t = env.HP2P_TELEMETRY.get(env.HP2P_TELEMETRY.idFromName("global"));
await t.errors(Date.now() - 24 * 3600_000, undefined, 50); // errors grouped by code, recent ones with log lines
await t.summary(Date.now() - 24 * 3600_000);                // routes, timings, key exchange, pairing, relay, rate limits
await t.recent(100);                                        // newest events
await t.sessions(Date.now() - 7 * 86400_000, 1000);         // connection reports, newest first
await t.session(runId);                                     // one run's reports and errors together
```

A connection report may also carry a run id (`session`, the same one as the client's error reports), `outcome` (`connected`, `failed` or `abandoned`) with a short `failure` cause, and bytes sent and received, beside the state machine's `state` and `history`. The Worker adds the device kind (OS, browser, phone or desktop) from the User-Agent, which isn't kept.

`worker/test/reader` is a minimal example. Both Workers must be on the same Cloudflare account.

### Error reports

When something fails, the `hp2p` daemon and CLI, `hp2p-node`, the browser library and the demo page send a short report to the Worker they use (`POST /errors`): an error code such as `pair.join` or `session.reconnect`, the component, version, platform, the stage it failed at (pairing, relay, upgrade), a random id for that run, a short message and its last 30 log lines. The Worker removes anything that looks like an IP address, a pairing code, a key, an email address or a URL query before storing it, adds country and network (ASN), and, with telemetry on, keeps it 30 days. Contents, keys and codes are never sent. Each code is sent at most once every 10 minutes per run, and typing mistakes (an unknown peer name, a missing file) aren't sent. Turn it off, together with the per-session connection reports, with `hp2p up --no-reports` (saved until `--reports`), `HP2P_NO_REPORTS=1` (or the older `HP2P_NO_ERROR_REPORTS=1`), `set_error_reports(false)` in the library, or `?noreports=1` on the demo page.

With telemetry on, `errors()` above lists them by code. Exceptions in the Worker itself are recorded the same way (`worker.exception`), and always logged to Workers Logs when `observability` is enabled.

## Rate limits

Per client IP, per minute, the template's defaults are 30 new pairing codes, 300 pairing mailbox requests, 150 relay connections, 100 connection and error reports together, and 100 ICE requests. Each pair's room may relay `RELAY_DAILY_MB` (1 GB) a day; direct paths don't count. They are sized for your own devices, a household or an office behind one address. A shared public instance should set tighter numbers in its own `wrangler.jsonc`; https://hp2p.csbaird.com does.

## Intent

See [INTENT.md](INTENT.md). Its Status section says which goals are built. Future goals, such as a mesh through group members, are in [ROADMAP.md](ROADMAP.md).


## Builds

There are no GitHub releases yet. After each merge to main that touches Rust or `install.sh`, CI builds static x86_64 and aarch64 binaries and uploads them, with SHA-256 checksums and `install.sh`, to a small download server (`dist/worker.js`, a Cloudflare Worker over an R2 bucket). Each build is kept under its commit (`/hp2p/<commit>/...`, the newest 30 are kept), and `/hp2p/latest.json` points at the one `install.sh` fetches. The server checks every checksum before moving that pointer, and it accepts uploads only with a GitHub OIDC token from this repository's `linux.yml` on main, so no keys are stored anywhere.

To roll back, run the "Linux binaries" workflow by hand on main and give the 12-character commit of an earlier build. `node dist/test.mjs` tests the server and `install.sh` locally in a few seconds.

## Licence

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

The vendored iroh in `vendor/iroh` keeps its own licence (MIT OR Apache-2.0); see [vendor/README.md](vendor/README.md).

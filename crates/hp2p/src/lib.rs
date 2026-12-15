//! HP2P (Happy 2P Eyeballs): peer to peer sessions for binaries and browsers.
//!
//! Every session starts over HTTPS through a Cloudflare Worker (an iroh relay per room,
//! WebSocket first), then upgrades to the best direct route it can find (a WebRTC data
//! channel, or iroh's own UDP hole punching natively) without interrupting the session,
//! and reports which routes worked and which were blocked.
pub mod device;
pub mod netinfo;
pub mod invite;
pub mod key;
pub mod node;
pub mod pairing;
pub mod poll;
pub mod report;
pub mod session;
pub mod signal;
pub mod stun;
pub mod transport;

#[cfg(not(target_family = "wasm"))]
#[path = "native.rs"]
pub mod platform;
#[cfg(target_family = "wasm")]
#[path = "web.rs"]
pub mod platform;
#[cfg(target_family = "wasm")]
pub mod wasm_api;

pub mod demo;
pub mod errors;
pub mod group;

/// The HP2P Worker used when none is given: an `HP2P_DEFAULT_WORKER` set at build time,
/// else the public one. `--worker`, `HP2P_WORKER` or `Options::new(url)` override it.
pub const DEFAULT_WORKER: &str = match option_env!("HP2P_DEFAULT_WORKER") {
    Some(w) => w,
    None => "https://hp2p.csbaird.com",
};

/// Sent with every HTTP request to the Worker. With no User-Agent at all, Cloudflare's bot
/// protection on the Worker's zone treats the CLI as a bot and answers 403.
pub const USER_AGENT: &str = concat!("hp2p/", env!("CARGO_PKG_VERSION"), " (+https://github.com/calumsbaird/hp2p)");

pub use invite::{Invite, InviteSpec, Lobby, Ticket};
pub use key::{KeyDevice, KeyIdentity};
pub use node::{Datagram, Incoming, Node, NodeEvent, PeerInfo, PeerState};
pub use session::{Hosting, IceServer, Options, PairRecord, Session, host, join, reconnect};

/// An SVG QR code for an invite link.
pub fn qr_svg(text: &str) -> anyhow::Result<String> {
    let code = qrcode::QrCode::new(text.as_bytes())?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
}

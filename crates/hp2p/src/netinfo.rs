//! What each side's network looks like, and the steps a session took, for the page's
//! connection views (Connection, Sequence, Traffic) and `hp2p status`.
//!
//! Everything here can hold addresses, so none of it goes into the [`ConnectionReport`]
//! the Worker gets. It stays on the device, and the two devices swap their [`NetInfo`]
//! over the encrypted session (stream tag [`crate::signal::STREAM_NETINFO`]).
//!
//! [`ConnectionReport`]: crate::report::ConnectionReport
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// How a NAT maps one local UDP port to the outside, from asking two STUN servers (or one
/// server on two ports) from the same local port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatKind {
    /// No NAT: the address STUN saw is this device's own.
    Open,
    /// The same public port whoever it talks to ("full cone" and friends). Hole punching
    /// usually works.
    EndpointIndependent,
    /// A new public port for each destination ("symmetric"). The other device can't
    /// guess the port, so hole punching usually fails unless the other side is open.
    Symmetric,
    /// No STUN server answered over UDP.
    UdpBlocked,
    /// Only one answer, or none tried: can't tell.
    Unknown,
}

impl NatKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NatKind::Open => "open",
            NatKind::EndpointIndependent => "endpoint-independent",
            NatKind::Symmetric => "symmetric",
            NatKind::UdpBlocked => "udp-blocked",
            NatKind::Unknown => "unknown",
        }
    }
}

/// One device's network, as it found out for itself. Shown on both devices' pages.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetInfo {
    /// e.g. "symmetric"; see [`NatKind`].
    pub nat: String,
    /// The public address and port the first STUN server saw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<String>,
    /// Public ports seen by each STUN server, in the order asked. Different ports mean a
    /// symmetric NAT.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// The device's own address in 100.64.0.0/10: its ISP puts it behind carrier-grade NAT,
    /// a second NAT before the home router.
    #[serde(default)]
    pub cgnat: bool,
    /// The device's own (local) address, when it can see it. Browsers usually can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    /// Whether UDP reached a STUN server at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    /// "browser" or "binary".
    #[serde(default)]
    pub side: String,
    /// Plain notes, e.g. "the Worker saw a different public address (a second exit)".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl NetInfo {
    /// Bound what came from the other device: short strings, few notes.
    pub fn sanitized(mut self) -> Self {
        let cut = |s: &mut String, n: usize| {
            if s.chars().count() > n {
                *s = s.chars().take(n).collect();
            }
        };
        cut(&mut self.nat, 24);
        cut(&mut self.side, 12);
        if let Some(p) = &mut self.public {
            cut(p, 64);
        }
        if let Some(p) = &mut self.local {
            cut(p, 64);
        }
        self.ports.truncate(4);
        self.notes.truncate(4);
        for n in &mut self.notes {
            cut(n, 160);
        }
        self
    }
}

/// What two STUN answers from one local port say about the NAT.
pub fn classify(local: Option<Ipv4Addr>, first: Option<(Ipv4Addr, u16)>, second: Option<(Ipv4Addr, u16)>) -> NatKind {
    match (first, second) {
        (None, None) => NatKind::UdpBlocked,
        (Some((ip, _)), _) | (None, Some((ip, _))) if Some(ip) == local => NatKind::Open,
        (Some((_, a)), Some((_, b))) if a == b => NatKind::EndpointIndependent,
        (Some(_), Some(_)) => NatKind::Symmetric,
        _ => NatKind::Unknown,
    }
}

/// 100.64.0.0/10, the shared address space ISPs use for carrier-grade NAT (RFC 6598).
pub fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (64..128).contains(&o[1])
}

/// One step of a session, for the sequence diagram: who sent what to whom, and when.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    /// Milliseconds since the Unix epoch, so the page can line it up with its own steps.
    pub at: f64,
    /// "this", "worker", "stun", "turn" or "peer". `from == to` is a note on that lane.
    pub from: String,
    pub to: String,
    pub label: String,
    /// "relay" (through the Worker), "e2e" (inside the encrypted session), "stun",
    /// "turn", "blocked", "ok" or "note".
    pub kind: String,
}

/// One ICE candidate from an SDP, address included.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// "host", "host-mdns", "srflx", "prflx" or "relay".
    #[serde(rename = "type")]
    pub kind: String,
    /// "udp", "tcp-active", "tcp-passive"...
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// For srflx and relay: the address it maps (srflx) or the public address the TURN
    /// server saw (relay). Browsers often hide it (0.0.0.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related: Option<String>,
}

/// Every candidate in an SDP, deduplicated, in SDP order.
pub fn candidates(sdp: &str) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = vec![];
    for line in sdp.lines() {
        let Some(c) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let f: Vec<&str> = c.split_whitespace().collect();
        // foundation component transport priority address port "typ" type [raddr x rport y] [tcptype t]
        if f.len() < 8 || f[6] != "typ" {
            continue;
        }
        let mut protocol = f[2].to_ascii_lowercase();
        let after = |k: &str| f.iter().position(|x| *x == k).and_then(|i| f.get(i + 1)).copied();
        if let Some(t) = after("tcptype") {
            protocol = format!("tcp-{t}");
        }
        let mut kind = f[7].to_string();
        if kind == "host" && f[4].ends_with(".local") {
            kind = "host-mdns".into();
        }
        let related = match (after("raddr"), after("rport")) {
            (Some(a), Some(p)) if a != "0.0.0.0" && a != "::" => Some(format!("{a}:{p}")),
            _ => None,
        };
        let cand = Candidate { kind, protocol, address: f[4].to_string(), port: f[5].parse().unwrap_or(0), related };
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let local = Some(ip("192.168.1.2"));
        assert_eq!(classify(local, None, None), NatKind::UdpBlocked);
        assert_eq!(
            classify(local, Some((ip("203.0.113.1"), 5000)), Some((ip("203.0.113.1"), 5000))),
            NatKind::EndpointIndependent
        );
        assert_eq!(
            classify(local, Some((ip("203.0.113.1"), 5000)), Some((ip("203.0.113.1"), 5003))),
            NatKind::Symmetric
        );
        assert_eq!(classify(local, Some((ip("203.0.113.1"), 5000)), None), NatKind::Unknown);
        assert_eq!(classify(Some(ip("203.0.113.1")), Some((ip("203.0.113.1"), 5000)), None), NatKind::Open);
        assert!(is_cgnat(ip("100.72.14.9")));
        assert!(!is_cgnat(ip("100.128.0.1")));
        assert!(!is_cgnat(ip("10.0.0.5")));
    }

    #[test]
    fn parses_candidates_with_addresses() {
        let sdp = "a=candidate:1 1 udp 2130706431 192.168.1.2 5000 typ host\r\n\
                   a=candidate:2 1 UDP 1694498815 203.0.113.24 51820 typ srflx raddr 0.0.0.0 rport 0\r\n\
                   a=candidate:3 1 udp 41885439 162.159.207.12 40112 typ relay raddr 203.0.113.24 rport 51877\r\n\
                   a=candidate:4 1 tcp 1518280447 192.168.1.2 9 typ host tcptype active\r\n\
                   a=candidate:1 1 udp 2130706431 192.168.1.2 5000 typ host\r\n";
        let c = candidates(sdp);
        assert_eq!(c.len(), 4, "deduplicated");
        assert_eq!(c[1].kind, "srflx");
        assert_eq!(c[1].related, None, "a hidden raddr isn't kept");
        assert_eq!(c[2].related.as_deref(), Some("203.0.113.24:51877"));
        assert_eq!(c[3].protocol, "tcp-active");
    }

    #[test]
    fn sanitizes_peer_info() {
        let n = NetInfo { nat: "x".repeat(100), notes: vec!["n".into(); 10], ..Default::default() }.sanitized();
        assert_eq!(n.nat.len(), 24);
        assert_eq!(n.notes.len(), 4);
    }
}

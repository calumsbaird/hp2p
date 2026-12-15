//! Public address lookup for installed apps.
//!
//! To punch a direct path through two home routers, each app has to know the address and
//! port its router shows to the internet. iroh normally asks its relay for that over QUIC,
//! but HP2P's relay is a Cloudflare Worker, which only takes web traffic. So the app asks
//! Cloudflare's STUN server instead (the same one browsers use for WebRTC), from the very
//! UDP port iroh will then bind, and hands the answer to iroh as a direct address.
//!
//! The probe socket is closed before iroh binds the same port. The router keeps the
//! mapping for that local port (UDP mappings last 30 s or more and are refreshed by iroh's
//! own traffic), so on the usual routers the address STUN saw is the one the peer can reach.

use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(not(target_family = "wasm"))]
use std::{net::SocketAddr, time::Duration};

const MAGIC: u32 = 0x2112_A442;

/// Where the probe goes: Cloudflare's STUN server, the same one the page's WebRTC uses.
pub const STUN_SERVER: &str = "stun.cloudflare.com:3478";
/// A second place to ask, from the same local port, to tell what kind of NAT this is: a
/// NAT that gives each destination its own public port ("symmetric") shows two ports.
pub const STUN_SERVER_ALT: &str = "stun.cloudflare.com:53";

/// A STUN Binding Request (RFC 8489) with transaction id `txid`.
pub fn binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    // Length 0: no attributes.
    b[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    b[8..20].copy_from_slice(&txid);
    b
}

/// The IPv4 address in a Binding Success Response for `txid`: XOR-MAPPED-ADDRESS, or
/// MAPPED-ADDRESS from an old server.
pub fn parse_response(msg: &[u8], txid: [u8; 12]) -> Option<SocketAddrV4> {
    if msg.len() < 20 || u16::from_be_bytes([msg[0], msg[1]]) != 0x0101 {
        return None;
    }
    if u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]) != MAGIC || msg[8..20] != txid {
        return None;
    }
    let len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
    let body = msg.get(20..20 + len)?;
    let (mut i, mut plain) = (0, None);
    while i + 4 <= body.len() {
        let typ = u16::from_be_bytes([body[i], body[i + 1]]);
        let alen = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let v = body.get(i + 4..i + 4 + alen)?;
        if alen >= 8 && v[1] == 0x01 {
            let port = u16::from_be_bytes([v[2], v[3]]);
            let ip = [v[4], v[5], v[6], v[7]];
            match typ {
                0x0020 => {
                    let m = MAGIC.to_be_bytes();
                    let port = port ^ (MAGIC >> 16) as u16;
                    let ip = Ipv4Addr::new(ip[0] ^ m[0], ip[1] ^ m[1], ip[2] ^ m[2], ip[3] ^ m[3]);
                    return Some(SocketAddrV4::new(ip, port));
                }
                0x0001 => plain = Some(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
                _ => {}
            }
        }
        i += 4 + alen.div_ceil(4) * 4;
    }
    plain
}

/// What the lookup found.
#[derive(Debug, Clone, Default)]
pub struct Probe {
    /// The local UDP port the probe went out from, which iroh then binds.
    pub local_port: u16,
    /// The address and port Cloudflare's STUN server saw, if it answered.
    pub mapped: Option<SocketAddrV4>,
    /// Why there's no answer, when there isn't one.
    pub error: Option<String>,
    /// The address and port [`STUN_SERVER_ALT`] saw from the same local port.
    pub mapped_alt: Option<SocketAddrV4>,
    /// This device's own IPv4 address on the way out (the one the router sees).
    pub local_ip: Option<Ipv4Addr>,
}

impl Probe {
    /// What the two answers say about this network.
    pub fn net_info(&self) -> crate::netinfo::NetInfo {
        use crate::netinfo::{NetInfo, classify, is_cgnat};
        let kind = if self.error.as_deref().is_some_and(|e| !e.contains("no answer")) && self.mapped.is_none() {
            crate::netinfo::NatKind::Unknown
        } else {
            classify(
                self.local_ip,
                self.mapped.map(|m| (*m.ip(), m.port())),
                self.mapped_alt.map(|m| (*m.ip(), m.port())),
            )
        };
        let mut notes = vec![];
        if let (Some(a), Some(b)) = (self.mapped, self.mapped_alt)
            && a.ip() != b.ip()
        {
            notes.push(format!(
                "two STUN answers came from different public IPs ({} and {}): more than one exit",
                a.ip(),
                b.ip()
            ));
        }
        let cgnat = self.local_ip.is_some_and(is_cgnat);
        if cgnat {
            notes.push(
                "this device's own address is in 100.64.0.0/10: the ISP adds a second NAT (carrier-grade)".into(),
            );
        }
        NetInfo {
            nat: kind.as_str().into(),
            public: self.mapped.or(self.mapped_alt).map(|m| m.to_string()),
            ports: [self.mapped, self.mapped_alt].iter().flatten().map(|m| m.port()).collect(),
            cgnat,
            local: self.local_ip.map(|i| i.to_string()),
            udp: Some(self.mapped.is_some() || self.mapped_alt.is_some()),
            side: "binary".into(),
            notes,
        }
    }
}

/// This device's IPv4 address towards the internet: the source address the OS would pick
/// for a packet to a public address. A connected UDP socket sends nothing.
#[cfg(not(target_family = "wasm"))]
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    s.connect((Ipv4Addr::new(1, 1, 1, 1), 53)).ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Asks the STUN server, from a fresh UDP port, what address it sees, and asks the second
/// one from the same port, to tell the NAT's kind. Gives up after about a second and a half
/// (UDP blocked, as on many company networks).
#[cfg(not(target_family = "wasm"))]
pub async fn probe() -> Probe {
    use rand::RngCore;
    let local_ip = local_ipv4();
    let sock = match tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(e) => {
            return Probe { error: Some(format!("couldn't open a UDP port: {e}")), local_ip, ..Default::default() };
        }
    };
    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let lookup = |name: &'static str| async move {
        tokio::net::lookup_host(name).await.ok().and_then(|mut it| it.find(SocketAddr::is_ipv4))
    };
    let Some(server) = lookup(STUN_SERVER).await else {
        return Probe {
            local_port,
            local_ip,
            error: Some(format!("couldn't look up {STUN_SERVER}")),
            ..Default::default()
        };
    };
    let alt = lookup(STUN_SERVER_ALT).await;
    let mut txid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut txid);
    let mut txid_alt = txid;
    txid_alt[0] ^= 0xff;
    let (req, req_alt) = (binding_request(txid), binding_request(txid_alt));
    let mut buf = [0u8; 576];
    let (mut mapped, mut mapped_alt) = (None, None);
    // Three tries, 250, 500 and 750 ms apart, in case a packet is lost.
    for wait in [250u64, 500, 750] {
        if mapped.is_none()
            && let Err(e) = sock.send_to(&req, server).await
        {
            return Probe {
                local_port,
                local_ip,
                error: Some(format!("couldn't send to {STUN_SERVER}: {e}")),
                ..Default::default()
            };
        }
        if let (None, Some(a)) = (mapped_alt, alt) {
            let _ = sock.send_to(&req_alt, a).await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait);
        while let Ok(Ok((n, from))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
            if from == server && mapped.is_none() {
                mapped = parse_response(&buf[..n], txid);
            }
            if Some(from) == alt && mapped_alt.is_none() {
                mapped_alt = parse_response(&buf[..n], txid_alt);
            }
            if mapped.is_some() && (mapped_alt.is_some() || alt.is_none()) {
                break;
            }
        }
        if mapped.is_some() && (mapped_alt.is_some() || alt.is_none()) {
            break;
        }
    }
    let error = mapped.is_none().then(|| format!("no answer from {STUN_SERVER} over UDP (UDP may be blocked)"));
    Probe { local_port, mapped, error, mapped_alt, local_ip }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout() {
        let r = binding_request([7; 12]);
        assert_eq!(&r[0..4], &[0, 1, 0, 0]);
        assert_eq!(&r[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&r[8..], &[7; 12]);
    }

    #[test]
    fn parses_xor_mapped_address() {
        let txid = [3; 12];
        // 203.0.113.9:54321, XORed with the magic cookie.
        let port = 54321u16 ^ 0x2112;
        let ip = [203 ^ 0x21, 0 ^ 0x12, 113 ^ 0xA4, 9 ^ 0x42];
        let mut m = vec![0x01, 0x01, 0, 12, 0x21, 0x12, 0xA4, 0x42];
        m.extend_from_slice(&txid);
        m.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
        m.extend_from_slice(&port.to_be_bytes());
        m.extend_from_slice(&ip);
        assert_eq!(parse_response(&m, txid), Some("203.0.113.9:54321".parse().unwrap()));
        // Another transaction's answer is ignored.
        assert_eq!(parse_response(&m, [4; 12]), None);
    }

    #[test]
    fn parses_plain_mapped_address() {
        let txid = [5; 12];
        let mut m = vec![0x01, 0x01, 0, 12, 0x21, 0x12, 0xA4, 0x42];
        m.extend_from_slice(&txid);
        m.extend_from_slice(&[0x00, 0x01, 0, 8, 0, 1, 0x1F, 0x90, 198, 51, 100, 7]);
        assert_eq!(parse_response(&m, txid), Some("198.51.100.7:8080".parse().unwrap()));
    }
}

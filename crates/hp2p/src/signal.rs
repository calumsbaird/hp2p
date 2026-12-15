//! WebRTC signaling over the iroh connection itself.
//!
//! Once the session is up on the relay, the side that dialed opens one bi-directional
//! stream on the session ALPN, writes a one-byte stream tag, and the two sides swap
//! length-prefixed JSON messages: the offer and the answer, each with every ICE candidate
//! already in the SDP (no trickle; the session is already working, so a short wait for
//! gathering costs nothing visible).
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// First byte of a stream: what it is for.
pub const STREAM_SIGNAL: u8 = 1;
pub const STREAM_APP: u8 = 2;
/// One message each way after connecting: what the device is (see `device`). Older
/// builds ignore stream tags they don't know.
pub const STREAM_HELLO: u8 = 3;
/// One message, any time: this device's network as it found out ([`crate::netinfo::NetInfo`]),
/// for the other device's connection views. Older builds ignore it.
pub const STREAM_NETINFO: u8 = 5;
/// A stream for a named protocol (see [`crate::node`]): a one-byte name length, then the
/// name, then whatever that protocol says. Older builds ignore it.
pub const STREAM_PROTO: u8 = 4;
/// Longest protocol name, in bytes.
pub const MAX_PROTO_NAME: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    /// e.g. "Safari 26 on iPhone" or "hp2p app on Linux".
    pub device: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMsg {
    /// `direct_only`: a retry while TURN carries the session, to see if a direct pair
    /// works now. The answering side leaves TURN out too. Older builds ignore the flag.
    Offer {
        sdp: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        direct_only: bool,
    },
    Answer { sdp: String },
    /// The other side couldn't set up WebRTC at all; carries a short reason.
    Unavailable { reason: String },
    /// From the answering side: please try WebRTC again (it came back from the background,
    /// or its network changed). Only the dialing side offers, so the two never offer at once.
    Retry,
}

pub fn encode(msg: &SignalMsg) -> Vec<u8> {
    let j = serde_json::to_vec(msg).expect("serialize");
    let mut out = (j.len() as u32).to_be_bytes().to_vec();
    out.extend(j);
    out
}

pub async fn read(r: &mut iroh::endpoint::RecvStream) -> Result<SignalMsg> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > 64 * 1024 {
        bail!("signal message too large");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Candidate types with their protocol, from an SDP: "host", "srflx", "prflx", "relay",
/// and "host-mdns" for a host candidate whose address is hidden behind a `.local` name
/// (the peer can only use it if it can resolve that name on the same network).
pub fn candidate_types(sdp: &str) -> Vec<(String, String)> {
    let mut out = vec![];
    for line in sdp.lines() {
        let Some(c) = line.trim().strip_prefix("a=candidate:") else { continue };
        let f: Vec<&str> = c.split_whitespace().collect();
        // foundation component transport priority address port "typ" type ...
        if f.len() >= 8 && f[6] == "typ" {
            let mut proto = f[2].to_ascii_lowercase();
            if let Some(i) = f.iter().position(|x| *x == "tcptype") {
                proto = format!("tcp-{}", f.get(i + 1).unwrap_or(&""));
            }
            let mut ty = f[7].to_string();
            if ty == "host" && f[4].ends_with(".local") {
                ty = "host-mdns".into();
            }
            out.push((ty, proto));
        }
    }
    out
}

/// Public IPs from the server-reflexive candidates in an SDP. Used only to tell whether
/// both ends sit behind the same public address; never reported.
pub fn srflx_ips(sdp: &str) -> Vec<String> {
    let mut out = vec![];
    for line in sdp.lines() {
        let Some(c) = line.trim().strip_prefix("a=candidate:") else { continue };
        let f: Vec<&str> = c.split_whitespace().collect();
        if f.len() >= 8 && f[6] == "typ" && f[7] == "srflx" && !out.iter().any(|x| x == f[4]) {
            out.push(f[4].to_string());
        }
    }
    out
}

/// Whether the two SDPs share a reflexive (public) IP; None if either has none.
pub fn same_public_ip(a: &str, b: &str) -> Option<bool> {
    let (x, y) = (srflx_ips(a), srflx_ips(b));
    if x.is_empty() || y.is_empty() {
        return None;
    }
    Some(x.iter().any(|i| y.contains(i)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_candidates() {
        let sdp = "v=0\r\na=candidate:1 1 udp 2130706431 192.168.1.2 5000 typ host\r\na=candidate:2 1 UDP 1694498815 1.2.3.4 6000 typ srflx raddr 0.0.0.0 rport 0\r\n";
        let c = super::candidate_types(sdp);
        assert_eq!(c, vec![("host".into(), "udp".into()), ("srflx".into(), "udp".into())]);
        let m = super::candidate_types("a=candidate:3 1 udp 2113937151 3f1c0b2e-1d.local 5000 typ host\r\n");
        assert_eq!(m, vec![("host-mdns".into(), "udp".into())]);
        let other = "a=candidate:9 1 udp 1 1.2.3.4 7000 typ srflx raddr 0.0.0.0 rport 0\r\n";
        assert_eq!(super::same_public_ip(sdp, other), Some(true));
        assert_eq!(super::same_public_ip(sdp, "a=candidate:9 1 udp 1 5.6.7.8 7000 typ srflx\r\n"), Some(false));
        assert_eq!(super::same_public_ip(sdp, ""), None);
        // Older builds' offers carry no flag.
        let m: super::SignalMsg = serde_json::from_str(r#"{"type":"offer","sdp":"x"}"#).unwrap();
        assert!(matches!(m, super::SignalMsg::Offer { direct_only: false, .. }));
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMsg {
    Offer { sdp: String },
    Answer { sdp: String },
    /// The other side couldn't set up WebRTC at all; carries a short reason.
    Unavailable { reason: String },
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

/// Candidate types ("host", "srflx", "prflx", "relay") with their protocol, from an SDP.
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
            out.push((f[7].to_string(), proto));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_candidates() {
        let sdp = "v=0\r\na=candidate:1 1 udp 2130706431 192.168.1.2 5000 typ host\r\na=candidate:2 1 UDP 1694498815 1.2.3.4 6000 typ srflx raddr 0.0.0.0 rport 0\r\n";
        let c = super::candidate_types(sdp);
        assert_eq!(c, vec![("host".into(), "udp".into()), ("srflx".into(), "udp".into())]);
    }
}

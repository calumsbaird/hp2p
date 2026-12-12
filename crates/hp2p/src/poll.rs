//! The relay over plain HTTPS long-polling, for networks whose proxy breaks WebSockets.
//!
//! It speaks the same iroh relay frames as the WebSocket relay (challenge, signed
//! ClientAuth, datagrams addressed by endpoint id), carried in ordinary requests to the
//! Worker: `POST poll/open`, `POST poll/send` and a held-open `GET poll/recv`. The Worker
//! routes between polling and WebSocket members of a room, so only the blocked side needs it.
//!
//! To iroh it is a custom transport whose address is `CustomAddr(POLL_TRANSPORT_ID, peer)`.
//! It is idle until [`PollRelay::start`] is called.
use std::{
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use iroh::{
    EndpointId, RelayUrl, SecretKey, TransportAddr,
    endpoint::transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit},
};
use iroh_base::CustomAddr;
use tokio::sync::mpsc;

use crate::platform;

/// Transport id for the polling relay ("PL").
pub const POLL_TRANSPORT_ID: u64 = 0x504c;

const CLIENT_AUTH: u8 = 1;
const SERVER_CHALLENGE: u8 = 0;
const SERVER_CONFIRMS_AUTH: u8 = 2;
const SERVER_DENIES_AUTH: u8 = 3;
const CLIENT_TO_RELAY: u8 = 4;
const RELAY_TO_CLIENT: u8 = 6;
const RELAY_TO_CLIENT_BATCH: u8 = 7;
const PING: u8 = 9;
const PONG: u8 = 10;

pub fn poll_addr(peer: EndpointId) -> CustomAddr {
    CustomAddr::from((POLL_TRANSPORT_ID, &peer.as_bytes()[..]))
}

pub fn poll_transport_addr(peer: EndpointId) -> TransportAddr {
    TransportAddr::Custom(poll_addr(peer))
}

fn records(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![];
    for f in frames {
        out.extend((f.len() as u32).to_be_bytes());
        out.extend(f);
    }
    out
}

fn unrecords(mut b: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    while b.len() >= 4 {
        let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        if b.len() < 4 + n {
            break;
        }
        out.push(&b[4..4 + n]);
        b = &b[4 + n..];
    }
    out
}

#[derive(Debug, Clone)]
pub struct PollRelay {
    me: EndpointId,
    out_tx: mpsc::Sender<(EndpointId, Bytes)>,
    out_rx: Arc<Mutex<Option<mpsc::Receiver<(EndpointId, Bytes)>>>>,
    in_tx: mpsc::Sender<(EndpointId, Bytes)>,
    in_rx: Arc<Mutex<Option<mpsc::Receiver<(EndpointId, Bytes)>>>>,
    active: Arc<std::sync::atomic::AtomicBool>,
    local: n0_watcher::Watchable<Vec<CustomAddr>>,
}

impl PollRelay {
    pub fn new(me: EndpointId) -> Self {
        let (out_tx, out_rx) = mpsc::channel(1024);
        let (in_tx, in_rx) = mpsc::channel(1024);
        Self {
            me,
            out_tx,
            out_rx: Arc::new(Mutex::new(Some(out_rx))),
            in_tx,
            in_rx: Arc::new(Mutex::new(Some(in_rx))),
            active: Default::default(),
            local: n0_watcher::Watchable::new(vec![poll_addr(me)]),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Open a polling session on the room's relay and authenticate as `sk`.
    pub async fn start(&self, room: &RelayUrl, sk: &SecretKey) -> Result<()> {
        let base = room.to_string();
        let open =
            platform::http_post_json(&format!("{base}poll/open"), &serde_json::json!({})).await?;
        let sid = open["sid"]
            .as_str()
            .ok_or_else(|| anyhow!("no sid"))?
            .to_string();
        let canonical = open["relayUrl"]
            .as_str()
            .ok_or_else(|| anyhow!("no relayUrl"))?
            .to_string();
        let recv_url = format!("{base}poll/recv?sid={sid}&wait=20000");
        let send_url = format!("{base}poll/send?sid={sid}");

        // Handshake: challenge -> signed ClientAuth -> confirmation.
        let body =
            platform::http_get_bytes(&format!("{base}poll/recv?sid={sid}&wait=5000")).await?;
        let frames = unrecords(&body);
        let ch = frames
            .iter()
            .find(|f| f.first() == Some(&SERVER_CHALLENGE))
            .ok_or_else(|| anyhow!("no challenge"))?;
        let challenge = &ch[1..];
        let mut material = challenge.to_vec();
        material.extend(canonical.as_bytes());
        let msg = blake3::derive_key("iroh-relay handshake v3 challenge signature", &material);
        let sig = sk.sign(&msg);
        let mut auth = vec![CLIENT_AUTH];
        auth.extend(sk.public().as_bytes());
        auth.push(64); // postcard length prefix of the signature
        auth.extend(sig.to_bytes());
        platform::http_post_bytes(&send_url, records(&[auth])).await?;
        let mut confirmed = false;
        for _ in 0..3 {
            let body =
                platform::http_get_bytes(&format!("{base}poll/recv?sid={sid}&wait=5000")).await?;
            for f in unrecords(&body) {
                match f.first() {
                    Some(&SERVER_CONFIRMS_AUTH) => confirmed = true,
                    Some(&SERVER_DENIES_AUTH) => {
                        bail!("relay denied us: {}", String::from_utf8_lossy(&f[2..]))
                    }
                    _ => {}
                }
            }
            if confirmed {
                break;
            }
        }
        if !confirmed {
            bail!("relay didn't confirm the polling session");
        }
        self.active
            .store(true, std::sync::atomic::Ordering::Relaxed);

        // Receive loop.
        let in_tx = self.in_tx.clone();
        let pong_tx = self.out_tx.clone();
        let active = self.active.clone();
        let me = self.me;
        platform::spawn(async move {
            loop {
                let body = match platform::http_get_bytes(&recv_url).await {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!("poll recv: {e:#}");
                        if e.to_string().contains("410") {
                            break;
                        }
                        platform::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                };
                for f in unrecords(&body) {
                    match f.first() {
                        Some(&RELAY_TO_CLIENT) if f.len() > 34 => {
                            if let Ok(src) = EndpointId::from_bytes(f[1..33].try_into().unwrap()) {
                                let _ = in_tx.try_send((src, Bytes::copy_from_slice(&f[34..])));
                            }
                        }
                        Some(&RELAY_TO_CLIENT_BATCH) if f.len() > 36 => {
                            if let Ok(src) = EndpointId::from_bytes(f[1..33].try_into().unwrap()) {
                                let seg = u16::from_be_bytes([f[34], f[35]]).max(1) as usize;
                                for c in f[36..].chunks(seg) {
                                    let _ = in_tx.try_send((src, Bytes::copy_from_slice(c)));
                                }
                            }
                        }
                        Some(&PING) => {
                            // Reply through the send loop, addressed to ourselves as a marker.
                            let _ = pong_tx.try_send((me, Bytes::copy_from_slice(&f[1..])));
                        }
                        _ => {}
                    }
                }
            }
            active.store(false, std::sync::atomic::Ordering::Relaxed);
        });

        // Send loop: batch whatever is queued into one request.
        let mut out_rx = self
            .out_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow!("already started"))?;
        let me = self.me;
        platform::spawn(async move {
            while let Some(first) = out_rx.recv().await {
                let mut batch = vec![first];
                while batch.len() < 64 {
                    match out_rx.try_recv() {
                        Ok(x) => batch.push(x),
                        Err(_) => break,
                    }
                }
                let frames: Vec<Vec<u8>> = batch
                    .into_iter()
                    .map(|(dst, data)| {
                        if dst == me {
                            let mut f = vec![PONG];
                            f.extend(&data[..]);
                            return f;
                        }
                        let mut f = vec![CLIENT_TO_RELAY];
                        f.extend(dst.as_bytes());
                        f.push(0); // ECN: not ECT
                        f.extend(&data[..]);
                        f
                    })
                    .collect();
                if let Err(e) = platform::http_post_bytes(&send_url, records(&frames)).await {
                    tracing::warn!("poll send: {e:#}");
                }
            }
        });
        Ok(())
    }
}

fn parse_addr(addr: &CustomAddr) -> io::Result<EndpointId> {
    let b: &[u8; 32] = addr
        .data()
        .try_into()
        .map_err(|_| io::Error::other("bad address length"))?;
    EndpointId::from_bytes(b).map_err(|_| io::Error::other("bad endpoint id"))
}

impl CustomTransport for PollRelay {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rx = self
            .in_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::Error::other("already bound"))?;
        Ok(Box::new(PollEndpoint {
            t: self.clone(),
            rx,
        }))
    }
}

#[derive(Debug)]
struct PollEndpoint {
    t: PollRelay,
    rx: mpsc::Receiver<(EndpointId, Bytes)>,
}

impl CustomEndpoint for PollEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.t.local.watch()
    }
    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(PollSender { t: self.t.clone() })
    }
    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let n = bufs.len().min(metas.len()).min(recv_infos.len());
        let mut count = 0;
        while count < n {
            let (from, data) = if count == 0 {
                match self.rx.poll_recv(cx) {
                    Poll::Ready(Some(i)) => i,
                    Poll::Ready(None) => return Poll::Ready(Err(io::Error::other("closed"))),
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                match self.rx.try_recv() {
                    Ok(i) => i,
                    Err(_) => break,
                }
            };
            if bufs[count].len() < data.len() {
                continue;
            }
            bufs[count][..data.len()].copy_from_slice(&data);
            metas[count].len = data.len();
            metas[count].stride = data.len();
            recv_infos[count] = RecvInfo::new(poll_addr(from), Some(poll_addr(self.t.me)));
            count += 1;
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}

#[derive(Debug)]
struct PollSender {
    t: PollRelay,
}

impl CustomSender for PollSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == POLL_TRANSPORT_ID && self.t.is_active()
    }
    fn poll_send(
        &self,
        _cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.t.is_active() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "polling relay not started",
            )));
        }
        let peer = parse_addr(dst)?;
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for c in transmit.contents.chunks(seg) {
            let _ = self.t.out_tx.try_send((peer, Bytes::copy_from_slice(c)));
        }
        Poll::Ready(Ok(()))
    }
}

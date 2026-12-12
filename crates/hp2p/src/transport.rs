//! A channel-backed iroh custom transport that carries QUIC packets over WebRTC data
//! channels (or anything else that moves datagrams between two known peers).
//!
//! iroh hands us packets addressed to `CustomAddr(WEBRTC_TRANSPORT_ID, <peer endpoint id>)`.
//! Each peer with an open data channel has an outgoing queue registered here; a pump task
//! (native: webrtc-rs, browser: RTCDataChannel) drains it into the channel. Messages that
//! arrive on a data channel are pushed into one shared incoming queue, which iroh polls.
//!
//! Datagram semantics: when a peer's queue is full we drop, like a full UDP socket buffer.
//! QUIC's congestion control and loss recovery handle the rest.
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use iroh::{
    EndpointId, TransportAddr,
    endpoint::transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit},
};
use iroh_base::CustomAddr;
use tokio::sync::mpsc;

/// Transport id for WebRTC data channels ("WR").
pub const WEBRTC_TRANSPORT_ID: u64 = 0x5752;
/// Outgoing queue depth per peer, in packets.
const PEER_QUEUE: usize = 512;
/// Shared incoming queue depth, in packets.
const INCOMING_QUEUE: usize = 1024;

pub fn webrtc_addr(peer: EndpointId) -> CustomAddr {
    CustomAddr::from((WEBRTC_TRANSPORT_ID, &peer.as_bytes()[..]))
}

pub fn webrtc_transport_addr(peer: EndpointId) -> TransportAddr {
    TransportAddr::Custom(webrtc_addr(peer))
}

fn parse_addr(addr: &CustomAddr) -> io::Result<EndpointId> {
    if addr.id() != WEBRTC_TRANSPORT_ID {
        return Err(io::Error::other("not a webrtc address"));
    }
    let b: &[u8; 32] = addr
        .data()
        .try_into()
        .map_err(|_| io::Error::other("bad address length"))?;
    EndpointId::from_bytes(b).map_err(|_| io::Error::other("bad endpoint id"))
}

#[derive(Debug, Default)]
struct Peers {
    out: HashMap<EndpointId, mpsc::Sender<Bytes>>,
}

/// The transport. Clone it freely; all clones share state.
#[derive(Debug, Clone)]
pub struct DataChannelTransport {
    me: EndpointId,
    peers: Arc<Mutex<Peers>>,
    in_tx: mpsc::Sender<(EndpointId, Bytes)>,
    in_rx: Arc<Mutex<Option<mpsc::Receiver<(EndpointId, Bytes)>>>>,
    local: n0_watcher::Watchable<Vec<CustomAddr>>,
}

/// What a data channel pump needs: packets to send to the peer, and a way to hand
/// received packets to iroh.
pub struct PeerLink {
    pub peer: EndpointId,
    pub outgoing: mpsc::Receiver<Bytes>,
    pub incoming: IncomingSink,
    /// Identifies this link, so a channel that closes late can't unlink its replacement.
    pub token: LinkToken,
}

/// Which link a data channel owns. Holds no sender, so the outgoing queue still closes
/// when the link is replaced.
#[derive(Clone, Debug)]
pub struct LinkToken(mpsc::WeakSender<Bytes>);

#[derive(Clone, Debug)]
pub struct IncomingSink {
    peer: EndpointId,
    tx: mpsc::Sender<(EndpointId, Bytes)>,
}

impl IncomingSink {
    /// Hand a packet received from the peer to iroh. Drops it if iroh is behind.
    pub fn push(&self, data: Bytes) {
        let _ = self.tx.try_send((self.peer, data));
    }
}

impl DataChannelTransport {
    pub fn new(me: EndpointId) -> Self {
        let (in_tx, in_rx) = mpsc::channel(INCOMING_QUEUE);
        Self {
            me,
            peers: Default::default(),
            in_tx,
            in_rx: Arc::new(Mutex::new(Some(in_rx))),
            local: n0_watcher::Watchable::new(vec![webrtc_addr(me)]),
        }
    }

    /// Register a peer whose data channel is open. Replaces any earlier link to it.
    pub fn link(&self, peer: EndpointId) -> PeerLink {
        let (tx, rx) = mpsc::channel(PEER_QUEUE);
        let token = LinkToken(tx.downgrade());
        self.peers.lock().unwrap().out.insert(peer, tx);
        PeerLink {
            peer,
            outgoing: rx,
            incoming: IncomingSink {
                peer,
                tx: self.in_tx.clone(),
            },
            token,
        }
    }

    /// Forget a peer's link (its data channel closed). iroh's path to it then fails and the
    /// connection falls back to the relay. Does nothing if a newer link has replaced it.
    pub fn unlink(&self, peer: &EndpointId, token: &LinkToken) {
        let mut g = self.peers.lock().unwrap();
        let mine = match (g.out.get(peer), token.0.upgrade()) {
            (Some(cur), Some(t)) => cur.same_channel(&t),
            _ => false,
        };
        if mine {
            g.out.remove(peer);
        }
    }

    pub fn is_linked(&self, peer: &EndpointId) -> bool {
        self.peers.lock().unwrap().out.contains_key(peer)
    }
}

impl CustomTransport for DataChannelTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rx = self
            .in_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::Error::other("already bound"))?;
        Ok(Box::new(DcEndpoint {
            t: self.clone(),
            rx,
        }))
    }
}

#[derive(Debug)]
struct DcEndpoint {
    t: DataChannelTransport,
    rx: mpsc::Receiver<(EndpointId, Bytes)>,
}

impl CustomEndpoint for DcEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.t.local.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(DcSender {
            peers: self.t.peers.clone(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let n = bufs.len().min(metas.len()).min(recv_infos.len());
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut count = 0;
        while count < n {
            let item = if count == 0 {
                match self.rx.poll_recv(cx) {
                    Poll::Ready(Some(i)) => i,
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::other("transport closed")));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                match self.rx.try_recv() {
                    Ok(i) => i,
                    Err(_) => break,
                }
            };
            let (from, data) = item;
            if bufs[count].len() < data.len() {
                continue; // oversized: drop
            }
            bufs[count][..data.len()].copy_from_slice(&data);
            metas[count].len = data.len();
            metas[count].stride = data.len();
            recv_infos[count] = RecvInfo::new(webrtc_addr(from), Some(webrtc_addr(self.t.me)));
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
struct DcSender {
    peers: Arc<Mutex<Peers>>,
}

impl CustomSender for DcSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        addr.id() == WEBRTC_TRANSPORT_ID
    }

    fn poll_send(
        &self,
        _cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let peer = parse_addr(dst)?;
        let tx = match self.peers.lock().unwrap().out.get(&peer) {
            Some(tx) => tx.clone(),
            None => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no data channel to peer",
                )));
            }
        };
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg) {
            match tx.try_send(Bytes::copy_from_slice(chunk)) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "data channel closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

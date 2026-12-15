//! Native platform pieces: HTTP, the pairing mailbox WebSocket, and WebRTC via webrtc-rs.
use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use bytes::BytesMut;
use futures::{SinkExt, StreamExt};
use iroh::EndpointId;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent},
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
RTCIceGatheringState, RTCIceServer, RTCSessionDescription,
    },
    runtime::default_runtime,
};

use crate::{session::IceServer, pairing::MailboxSocket, transport::DataChannelTransport};

pub fn spawn<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    tokio::spawn(f);
}

pub async fn sleep(d: Duration) {
    tokio::time::sleep(d).await
}

static PROXY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Route HTTP requests to the Worker through an explicit proxy.
pub fn set_proxy(url: &str) {
    let _ = PROXY.set(url.to_string());
}

/// Why a request failed, with a plain reason when Cloudflare challenged it rather than the
/// Worker answering: a CLI can't solve a challenge, so it reads as a bare 403.
fn failure(method: &str, url: &str, r: &reqwest::Response) -> String {
    let status = r.status();
    if r.headers().get("cf-mitigated").is_some_and(|v| v == "challenge") {
        return format!(
            "{method} {url}: {status}: Cloudflare challenged this request before it reached the Worker \
             (a bot or WAF setting on the Worker's zone); the zone's owner has to let it through"
        );
    }
    format!("{method} {url}: {status}")
}

fn http() -> reqwest::Client {
    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(30)).user_agent(crate::USER_AGENT);
    if let Some(p) = PROXY.get() {
        b = b.proxy(reqwest::Proxy::all(p).expect("proxy url"));
    }
    b.build().expect("http client")
}

/// The start of an error body; a challenge page is HTML and says nothing useful here.
async fn body_hint(r: reqwest::Response) -> String {
    let challenged = r.headers().get("cf-mitigated").is_some();
    let t = r.text().await.unwrap_or_default();
    if challenged { String::new() } else { t.chars().take(300).collect() }
}

pub async fn http_get_json(url: &str) -> Result<serde_json::Value> {
    let r = http().get(url).send().await?;
    let status = r.status();
    if !status.is_success() {
        let head = failure("GET", url, &r);
        bail!("{head}: {}", body_hint(r).await);
    }
    Ok(r.json().await?)
}

pub async fn http_post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
    let r = http().post(url).json(body).send().await?;
    let status = r.status();
    if !status.is_success() {
        let head = failure("POST", url, &r);
        bail!("{head}: {}", body_hint(r).await);
    }
    Ok(r.json().await.unwrap_or(serde_json::Value::Null))
}

pub async fn http_get_bytes(url: &str) -> Result<Vec<u8>> {
    let r = http().get(url).send().await?;
    let status = r.status();
    if !status.is_success() {
        bail!("{}", failure("GET", url, &r));
    }
    Ok(r.bytes().await?.to_vec())
}

pub async fn http_post_bytes(url: &str, body: Vec<u8>) -> Result<Vec<u8>> {
    let r = http().post(url).body(body).send().await?;
    let status = r.status();
    if !status.is_success() {
        bail!("{}", failure("POST", url, &r));
    }
    Ok(r.bytes().await?.to_vec())
}

/// The local UDP addresses WebRTC gathers host candidates from: every IPv4 interface, and
/// every IPv6 one too where the system has IPv6 (webrtc-rs skips loopback and link-local),
/// so two devices with global IPv6 addresses can connect directly with no NAT in the way,
/// and an IPv6-only network (NAT64) still gets host candidates.
fn udp_addrs() -> Vec<String> {
    let mut a = vec!["0.0.0.0:0".to_string()];
    if std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).is_ok() {
        a.push("[::]:0".to_string());
    }
    a
}

pub struct Mailbox(
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
);

pub async fn mailbox_connect(url: &str) -> Result<Mailbox> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = url.into_client_request()?;
    req.headers_mut().insert("user-agent", crate::USER_AGENT.parse()?);
    let ws = match PROXY.get() {
        None => tokio_tungstenite::connect_async(req).await.with_context(|| format!("joining {url}"))?.0,
        Some(p) => {
            // Through an HTTP proxy: CONNECT to the Worker, then the WebSocket handshake.
            let u = url::Url::parse(url)?;
            let host = u.host_str().ok_or_else(|| anyhow!("no host"))?.to_string();
            let port = u.port_or_known_default().unwrap_or(80);
            let pu = url::Url::parse(p)?;
            if pu.scheme() != "http" {
                // reqwest and iroh speak TLS to a proxy; this socket doesn't, and polling will.
                bail!("the pairing WebSocket needs an http:// proxy, not {}", pu.scheme());
            }
            let mut s = tokio::net::TcpStream::connect((pu.host_str().unwrap_or("127.0.0.1"), pu.port_or_known_default().unwrap_or(80))).await?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            s.write_all(connect_request(&host, port, &pu).as_bytes()).await?;
            // Read the proxy's answer up to the end of its headers, a byte at a time so nothing
            // of the TLS handshake that follows is swallowed.
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() > 8192 || s.read_u8().await.map(|b| head.push(b)).is_err() {
                    bail!("proxy closed the connection during CONNECT");
                }
            }
            let head = String::from_utf8_lossy(&head);
            let status = head.lines().next().unwrap_or("");
            if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
                bail!("proxy refused CONNECT: {status}");
            }
            tokio_tungstenite::client_async_tls(req, s).await.with_context(|| format!("joining {url}"))?.0
        }
    };
    Ok(Mailbox(ws))
}

/// A CONNECT request to `host:port`, with Basic proxy credentials when the proxy URL has
/// them (`http://user:pass@proxy:3128`), as reqwest and iroh send for the other requests.
fn connect_request(host: &str, port: u16, proxy: &url::Url) -> String {
    let mut r = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if !proxy.username().is_empty() {
        let dec = |v: &str| percent_encoding::percent_decode_str(v).decode_utf8_lossy().into_owned();
        let creds = format!("{}:{}", dec(proxy.username()), dec(proxy.password().unwrap_or("")));
        r += &format!("Proxy-Authorization: Basic {}\r\n", data_encoding::BASE64.encode(creds.as_bytes()));
    }
    r + "\r\n"
}

impl MailboxSocket for Mailbox {
    async fn send(&mut self, text: String) -> Result<()> {
        self.0.send(Message::Text(text)).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<String> {
        loop {
            match self.0.next().await {
                Some(Ok(Message::Text(t))) => return Ok(t),
                Some(Ok(Message::Close(f))) => bail!("mailbox closed: {f:?}"),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
                None => bail!("mailbox closed"),
            }
        }
    }
}

/// What this device is, for the peer's saved pairing, e.g. "hp2p app on Linux".
pub fn device_description() -> String {
    let os = match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Mac",
        "windows" => "Windows",
        "android" => "Android",
        "freebsd" => "FreeBSD",
        other => other,
    };
    format!("hp2p app on {os}")
}

// ------------------------------------------------------------------ WebRTC

const GATHER_CAP: Duration = Duration::from_secs(5);

struct Handler {
    gathered: watch::Sender<bool>,
    channels: mpsc::Sender<Arc<dyn DataChannel>>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            let _ = self.gathered.send(true);
        }
    }
    async fn on_data_channel(&self, dc: Arc<dyn DataChannel>) {
        let _ = self.channels.send(dc).await;
    }
}

/// One WebRTC peer connection carrying one unordered, unreliable data channel.
pub struct RtcPeer {
    pc: Arc<dyn PeerConnection>,
    gathered: watch::Receiver<bool>,
    incoming_dc: mpsc::Receiver<Arc<dyn DataChannel>>,
    dc: Option<Arc<dyn DataChannel>>,
}

impl RtcPeer {
    pub async fn new(ice: &[IceServer]) -> Result<Self> {
        let servers = ice
            .iter()
            .map(|s| RTCIceServer {
                urls: s.urls.clone(),
                username: s.username.clone().unwrap_or_default(),
                credential: s.credential.clone().unwrap_or_default(),
            })
            .collect();
        let config = RTCConfigurationBuilder::new().with_ice_servers(servers).build();
        let (gtx, grx) = watch::channel(false);
        let (ctx, crx) = mpsc::channel(4);
        let pc = PeerConnectionBuilder::new()
            .with_configuration(config)
            .with_handler(Arc::new(Handler { gathered: gtx, channels: ctx }))
            .with_runtime(default_runtime().ok_or_else(|| anyhow!("no webrtc runtime"))?)
            .with_udp_addrs(udp_addrs())
            .build()
            .await
            .map_err(|e| anyhow!("webrtc: {e}"))?;
        Ok(Self { pc: Arc::new(pc), gathered: grx, incoming_dc: crx, dc: None })
    }

    async fn wait_gathered(&mut self) -> Result<String> {
        // Non-trickle: wait for gathering to finish, at most 5 s. Stop early once a TURN
        // relay candidate is in together with a reflexive one, or 1.5 s after a relay one
        // turns up without it, so same-network candidates aren't cut off.
        let start = tokio::time::Instant::now();
        let deadline = start + GATHER_CAP;
        let mut relay_since = None;
        loop {
            let now = tokio::time::Instant::now();
            if *self.gathered.borrow() || now >= deadline {
                break;
            }
            if let Some(d) = self.pc.local_description().await {
                if d.sdp.contains(" typ relay") {
                    if d.sdp.contains(" typ srflx") {
                        break;
                    }
                    if now - *relay_since.get_or_insert(now) >= Duration::from_millis(1500) {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(self.pc.local_description().await.ok_or_else(|| anyhow!("no local description"))?.sdp)
    }

    /// Close the peer connection (and give up any TURN allocation it holds).
    pub fn close(&self) {
        let pc = self.pc.clone();
        tokio::spawn(async move {
            let _ = pc.close().await;
        });
    }

    /// Offerer: create the data channel and an offer with all candidates.
    pub async fn offer(&mut self) -> Result<String> {
        let init = webrtc::data_channel::RTCDataChannelInit {
            ordered: false,
            max_retransmits: Some(0),
            ..Default::default()
        };
        let dc = self.pc.create_data_channel("iroh", Some(init)).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        self.dc = Some(dc);
        let offer = self.pc.create_offer(None).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        self.pc.set_local_description(offer).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        self.wait_gathered().await
    }

    /// Answerer: take the offer and produce an answer with all candidates.
    pub async fn answer(&mut self, offer: String) -> Result<String> {
        let desc = RTCSessionDescription::offer(offer).map_err(|e| anyhow!("bad offer: {e}"))?;
        self.pc.set_remote_description(desc).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        let answer = self.pc.create_answer(None).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        self.pc.set_local_description(answer).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        self.wait_gathered().await
    }

    /// Offerer: apply the answer.
    pub async fn accept_answer(&mut self, answer: String) -> Result<()> {
        let desc = RTCSessionDescription::answer(answer).map_err(|e| anyhow!("bad answer: {e}"))?;
        self.pc.set_remote_description(desc).await.map_err(|e| anyhow!("webrtc: {e}"))?;
        Ok(())
    }

    /// Wait for the data channel to open, then wire it into the transport for `peer`.
    /// Resolves once packets can flow; the pump keeps running in the background.
    pub async fn run_channel(&mut self, transport: DataChannelTransport, peer: EndpointId, timeout: Duration) -> Result<()> {
        let dc = match self.dc.clone() {
            Some(dc) => dc,
            None => tokio::time::timeout(timeout, self.incoming_dc.recv())
                .await
                .map_err(|_| anyhow!("no data channel arrived"))?
                .ok_or_else(|| anyhow!("peer connection closed"))?,
        };
        let (open_tx, open_rx) = tokio::sync::oneshot::channel::<()>();
        let pc = self.pc.clone();
        tokio::spawn(async move {
            let mut open_tx = Some(open_tx);
            let mut link = None::<crate::transport::PeerLink>;
            loop {
                tokio::select! {
                    ev = dc.poll() => match ev {
                        Some(DataChannelEvent::OnOpen) => {
                            link = Some(transport.link(peer));
                            if let Some(t) = open_tx.take() { let _ = t.send(()); }
                        }
                        Some(DataChannelEvent::OnMessage(m)) => {
                            if let Some(l) = &link { l.incoming.push(m.data.freeze()); }
                        }
                        Some(DataChannelEvent::OnClose) | None => break,
                        _ => {}
                    },
                    pkt = async { match &mut link { Some(l) => l.outgoing.recv().await, None => std::future::pending().await } } => {
                        match pkt {
                            Some(p) => { let _ = dc.send(BytesMut::from(&p[..])).await; }
                            None => break,
                        }
                    }
                }
            }
            if let Some(l) = &link {
                transport.unlink(&peer, &l.token);
            }
            let _ = pc.close().await;
            tracing::info!("webrtc data channel closed");
        });
        tokio::time::timeout(timeout, open_rx)
            .await
            .map_err(|_| anyhow!("ICE found no working pair within {}s", timeout.as_secs()))?
            .map_err(|_| anyhow!("data channel closed before opening"))?;
        Ok(())
    }

    /// Candidate types of the pair in use. webrtc-rs 0.21 doesn't expose them reliably
    /// (no remote candidates in its stats, and server-reflexive and TURN candidates show
    /// up as "host"), so the native side doesn't guess; the browser side does report them.
    pub async fn selected_pair(&self) -> Option<(String, String)> {
        None
    }

    /// Candidate pairs with their checks: not available from webrtc-rs for the same
    /// reason, so the browser side's report carries the table.
    pub async fn pair_stats(&self) -> Vec<crate::report::PairStat> {
        vec![]
    }

    /// The pair carrying the channel in full: not available from webrtc-rs either.
    pub async fn path_detail(&self) -> Option<serde_json::Value> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn connect_request_credentials() {
        let plain = super::connect_request("w.example", 443, &url::Url::parse("http://proxy:3128").unwrap());
        assert_eq!(plain, "CONNECT w.example:443 HTTP/1.1\r\nHost: w.example:443\r\n\r\n");
        let auth = super::connect_request("w.example", 443, &url::Url::parse("http://me:p%40ss@proxy:3128").unwrap());
        // base64("me:p@ss")
        assert!(auth.contains("Proxy-Authorization: Basic bWU6cEBzcw==\r\n"), "{auth}");
        assert!(auth.ends_with("\r\n\r\n"));
    }
}

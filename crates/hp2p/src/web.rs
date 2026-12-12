//! Browser platform pieces: fetch, the pairing mailbox WebSocket, and WebRTC via the
//! browser's own RTCPeerConnection. Uses only globals (`fetch`, `setTimeout`, `WebSocket`,
//! `RTCPeerConnection`), so it also runs in Node with a WebRTC polyfill for tests.
use std::{cell::RefCell, rc::Rc, time::Duration};

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use iroh::EndpointId;
use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    MessageEvent, RtcConfiguration, RtcDataChannel, RtcDataChannelEvent, RtcDataChannelInit,
    RtcDataChannelType, RtcIceGatheringState, RtcIceServer, RtcPeerConnection, RtcSdpType,
    RtcSessionDescriptionInit,
};

use crate::{pairing::MailboxSocket, session::IceServer, transport::DataChannelTransport};

fn js_err(v: JsValue) -> anyhow::Error {
    anyhow!("{}", v.as_string().unwrap_or_else(|| format!("{v:?}")))
}

pub fn spawn<F: std::future::Future<Output = ()> + 'static>(f: F) {
    wasm_bindgen_futures::spawn_local(f);
}

pub async fn sleep(d: Duration) {
    let ms = d.as_millis().min(i32::MAX as u128) as i32;
    let p = Promise::new(&mut |resolve, _| {
        let set_timeout: Function = Reflect::get(&js_sys::global(), &"setTimeout".into())
            .unwrap()
            .into();
        let _ = set_timeout.call2(&JsValue::NULL, &resolve, &ms.into());
    });
    let _ = JsFuture::from(p).await;
}

async fn fetch_json(
    url: &str,
    method: &str,
    body: Option<&serde_json::Value>,
) -> Result<serde_json::Value> {
    let fetch: Function = Reflect::get(&js_sys::global(), &"fetch".into())
        .map_err(js_err)?
        .into();
    let init = Object::new();
    Reflect::set(&init, &"method".into(), &method.into()).map_err(js_err)?;
    if let Some(b) = body {
        Reflect::set(&init, &"body".into(), &serde_json::to_string(b)?.into()).map_err(js_err)?;
        let h = Object::new();
        Reflect::set(&h, &"content-type".into(), &"application/json".into()).map_err(js_err)?;
        Reflect::set(&init, &"headers".into(), &h).map_err(js_err)?;
    }
    let resp = JsFuture::from(Promise::from(
        fetch
            .call2(&JsValue::NULL, &url.into(), &init)
            .map_err(js_err)?,
    ))
    .await
    .map_err(js_err)?;
    let status = Reflect::get(&resp, &"status".into())
        .map_err(js_err)?
        .as_f64()
        .unwrap_or(0.0) as u16;
    let text_fn: Function = Reflect::get(&resp, &"text".into()).map_err(js_err)?.into();
    let text = JsFuture::from(Promise::from(text_fn.call0(&resp).map_err(js_err)?))
        .await
        .map_err(js_err)?;
    let text = text.as_string().unwrap_or_default();
    if !(200..300).contains(&status) {
        bail!("{method} {url}: {status}: {text}");
    }
    if text.is_empty() {
        Ok(serde_json::Value::Null)
    } else {
        Ok(serde_json::from_str(&text)?)
    }
}

async fn fetch_bytes(url: &str, method: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let fetch: Function = Reflect::get(&js_sys::global(), &"fetch".into())
        .map_err(js_err)?
        .into();
    let init = Object::new();
    Reflect::set(&init, &"method".into(), &method.into()).map_err(js_err)?;
    if let Some(b) = body {
        Reflect::set(&init, &"body".into(), &Uint8Array::from(&b[..])).map_err(js_err)?;
    }
    let resp = JsFuture::from(Promise::from(
        fetch
            .call2(&JsValue::NULL, &url.into(), &init)
            .map_err(js_err)?,
    ))
    .await
    .map_err(js_err)?;
    let status = Reflect::get(&resp, &"status".into())
        .map_err(js_err)?
        .as_f64()
        .unwrap_or(0.0) as u16;
    if !(200..300).contains(&status) {
        bail!("{method} {url}: {status}");
    }
    let ab: Function = Reflect::get(&resp, &"arrayBuffer".into())
        .map_err(js_err)?
        .into();
    let buf = JsFuture::from(Promise::from(ab.call0(&resp).map_err(js_err)?))
        .await
        .map_err(js_err)?;
    Ok(Uint8Array::new(&buf).to_vec())
}

pub async fn http_get_bytes(url: &str) -> Result<Vec<u8>> {
    fetch_bytes(url, "GET", None).await
}

pub async fn http_post_bytes(url: &str, body: Vec<u8>) -> Result<Vec<u8>> {
    fetch_bytes(url, "POST", Some(body)).await
}

pub async fn http_get_json(url: &str) -> Result<serde_json::Value> {
    fetch_json(url, "GET", None).await
}

pub async fn http_post_json(url: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
    fetch_json(url, "POST", Some(body)).await
}

/// The pairing mailbox over the global `WebSocket`. Its event handlers are leaked on
/// purpose: they're tiny, and a late close event must never hit a freed closure.
pub struct Mailbox {
    ws: web_sys::WebSocket,
    rx: tokio::sync::mpsc::UnboundedReceiver<Option<String>>,
}

pub async fn mailbox_connect(url: &str) -> Result<Mailbox> {
    let ws = web_sys::WebSocket::new(url).map_err(js_err)?;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let t1 = tx.clone();
    let onmsg = Closure::<dyn FnMut(MessageEvent)>::new(move |ev: MessageEvent| {
        if let Some(t) = ev.data().as_string() {
            let _ = t1.send(Some(t));
        }
    });
    ws.set_onmessage(Some(onmsg.as_ref().unchecked_ref()));
    onmsg.forget();
    let t2 = tx.clone();
    let onclose = Closure::<dyn FnMut(JsValue)>::new(move |_| {
        let _ = t2.send(None);
    });
    ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));
    ws.set_onerror(Some(onclose.as_ref().unchecked_ref()));
    onclose.forget();
    for _ in 0..200 {
        match ws.ready_state() {
            web_sys::WebSocket::OPEN => return Ok(Mailbox { ws, rx }),
            web_sys::WebSocket::CLOSED => bail!("couldn't open the pairing mailbox at {url}"),
            _ => sleep(Duration::from_millis(50)).await,
        }
    }
    bail!("timed out opening the pairing mailbox at {url}")
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        let _ = self.ws.close();
    }
}

impl MailboxSocket for Mailbox {
    async fn send(&mut self, text: String) -> Result<()> {
        self.ws.send_with_str(&text).map_err(js_err)
    }
    async fn recv(&mut self) -> Result<String> {
        match self.rx.recv().await {
            Some(Some(t)) => Ok(t),
            _ => bail!("mailbox closed"),
        }
    }
}

/// What this device is, for the peer's saved pairing, e.g. "Safari 26 on iPhone".
pub fn device_description() -> String {
    let ua = Reflect::get(&js_sys::global(), &"navigator".into())
        .and_then(|n| Reflect::get(&n, &"userAgent".into()))
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    crate::device::describe_user_agent(&ua)
}

// ------------------------------------------------------------------ WebRTC

pub struct RtcPeer {
    pc: RtcPeerConnection,
    dc: Option<RtcDataChannel>,
    incoming_dc: Rc<RefCell<Option<RtcDataChannel>>>,
    _ondc: Closure<dyn FnMut(RtcDataChannelEvent)>,
}

impl RtcPeer {
    pub async fn new(ice: &[IceServer]) -> Result<Self> {
        let cfg = RtcConfiguration::new();
        let servers = js_sys::Array::new();
        for s in ice {
            let srv = RtcIceServer::new();
            let urls = js_sys::Array::new();
            for u in &s.urls {
                urls.push(&u.into());
            }
            srv.set_urls(&urls);
            if let Some(u) = &s.username {
                srv.set_username(u);
            }
            if let Some(c) = &s.credential {
                srv.set_credential(c);
            }
            servers.push(&srv);
        }
        cfg.set_ice_servers(&servers);
        let pc = RtcPeerConnection::new_with_configuration(&cfg).map_err(js_err)?;
        let incoming_dc = Rc::new(RefCell::new(None));
        let slot = incoming_dc.clone();
        let ondc =
            Closure::<dyn FnMut(RtcDataChannelEvent)>::new(move |ev: RtcDataChannelEvent| {
                *slot.borrow_mut() = Some(ev.channel());
            });
        pc.set_ondatachannel(Some(ondc.as_ref().unchecked_ref()));
        Ok(Self {
            pc,
            dc: None,
            incoming_dc,
            _ondc: ondc,
        })
    }

    async fn wait_gathered(&self) -> Result<String> {
        // Non-trickle: wait for gathering to finish, at most 5 s. Stop early once a TURN
        // relay candidate is in together with a reflexive one, or 1.5 s after a relay one
        // turns up without it: host and reflexive candidates normally come first, and
        // cutting gathering short of them would lose same-network routes.
        let mut relay_since = None;
        for i in 0..100u32 {
            if self.pc.ice_gathering_state() == RtcIceGatheringState::Complete {
                break;
            }
            let sdp = self
                .pc
                .local_description()
                .map(|d| d.sdp())
                .unwrap_or_default();
            if sdp.contains(" typ relay") {
                if sdp.contains(" typ srflx") {
                    break;
                }
                let since = *relay_since.get_or_insert(i);
                if i - since >= 30 {
                    break;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
        Ok(self
            .pc
            .local_description()
            .ok_or_else(|| anyhow!("no local description"))?
            .sdp())
    }

    /// Close the peer connection (and give up any TURN allocation it holds).
    pub fn close(&self) {
        if let Some(dc) = &self.dc {
            dc.close();
        }
        self.pc.close();
    }

    async fn set_local(&self, desc: JsValue, ty: RtcSdpType) -> Result<()> {
        let sdp = Reflect::get(&desc, &"sdp".into())
            .map_err(js_err)?
            .as_string()
            .unwrap_or_default();
        let init = RtcSessionDescriptionInit::new(ty);
        init.set_sdp(&sdp);
        JsFuture::from(self.pc.set_local_description(&init))
            .await
            .map_err(js_err)?;
        Ok(())
    }

    async fn set_remote(&self, sdp: String, ty: RtcSdpType) -> Result<()> {
        let init = RtcSessionDescriptionInit::new(ty);
        init.set_sdp(&sdp);
        JsFuture::from(self.pc.set_remote_description(&init))
            .await
            .map_err(js_err)?;
        Ok(())
    }

    pub async fn offer(&mut self) -> Result<String> {
        let init = RtcDataChannelInit::new();
        init.set_ordered(false);
        init.set_max_retransmits(0);
        self.dc = Some(
            self.pc
                .create_data_channel_with_data_channel_dict("iroh", &init),
        );
        let offer = JsFuture::from(self.pc.create_offer())
            .await
            .map_err(js_err)?;
        self.set_local(offer, RtcSdpType::Offer).await?;
        self.wait_gathered().await
    }

    pub async fn answer(&mut self, offer: String) -> Result<String> {
        self.set_remote(offer, RtcSdpType::Offer).await?;
        let answer = JsFuture::from(self.pc.create_answer())
            .await
            .map_err(js_err)?;
        self.set_local(answer, RtcSdpType::Answer).await?;
        self.wait_gathered().await
    }

    pub async fn accept_answer(&mut self, answer: String) -> Result<()> {
        self.set_remote(answer, RtcSdpType::Answer).await
    }

    pub async fn run_channel(
        &mut self,
        transport: DataChannelTransport,
        peer: EndpointId,
        timeout: Duration,
    ) -> Result<()> {
        let steps = (timeout.as_millis() / 50) as usize;
        let mut dc = self.dc.clone();
        let mut i = 0;
        while dc.is_none() {
            dc = self.incoming_dc.borrow().clone();
            i += 1;
            if i > steps {
                bail!("no data channel arrived");
            }
            sleep(Duration::from_millis(50)).await;
        }
        let dc = dc.unwrap();
        dc.set_binary_type(RtcDataChannelType::Arraybuffer);
        // Wait for open.
        while dc.ready_state() != web_sys::RtcDataChannelState::Open {
            i += 1;
            if i > steps || dc.ready_state() == web_sys::RtcDataChannelState::Closed {
                bail!("ICE found no working pair within {}s", timeout.as_secs());
            }
            sleep(Duration::from_millis(50)).await;
        }
        let link = transport.link(peer);
        let sink = link.incoming.clone();
        let onmsg = Closure::<dyn FnMut(MessageEvent)>::new(move |ev: MessageEvent| {
            let data = ev.data();
            if data.is_string() {
                return;
            }
            sink.push(Bytes::from(Uint8Array::new(&data).to_vec()));
        });
        dc.set_onmessage(Some(onmsg.as_ref().unchecked_ref()));
        onmsg.forget();
        let t2 = transport.clone();
        let token = link.token.clone();
        let onclose = Closure::<dyn FnMut(JsValue)>::new(move |_| t2.unlink(&peer, &token));
        dc.set_onclose(Some(onclose.as_ref().unchecked_ref()));
        onclose.forget();
        let mut out = link.outgoing;
        let dc2 = dc.clone();
        let pc = self.pc.clone();
        spawn(async move {
            while let Some(p) = out.recv().await {
                if dc2.ready_state() != web_sys::RtcDataChannelState::Open {
                    break;
                }
                // Like a full socket buffer: drop rather than queue without bound.
                if dc2.buffered_amount() > 1 << 20 {
                    continue;
                }
                let _ = dc2.send_with_u8_array(&p);
            }
            // The channel closed, or a newer one replaced it: let this connection go
            // (and any TURN allocation it holds).
            dc2.close();
            pc.close();
        });
        Ok(())
    }

    /// Every candidate pair from getStats(), with the checks each way. Candidate kinds
    /// and protocols only, never addresses. At most 16, the busiest first.
    pub async fn pair_stats(&self) -> Vec<crate::report::PairStat> {
        let Some(all) = self.stats().await else {
            return vec![];
        };
        let get =
            |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok().and_then(|v| v.as_string());
        let num = |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok().and_then(|v| v.as_f64());
        let kind = |id: Option<String>| -> String {
            let Some(id) = id else { return "?".into() };
            let Some(c) = all.iter().find(|s| get(s, "id").as_deref() == Some(&id)) else {
                return "?".into();
            };
            let mut ty = get(c, "candidateType").unwrap_or_else(|| "?".into());
            // An mDNS name that resolved still reads "host"; one we never learned shows up
            // as the address the checks came from ("prflx").
            if ty == "host" && get(c, "address").is_some_and(|a| a.ends_with(".local")) {
                ty = "host-mdns".into();
            }
            format!("{ty}/{}", get(c, "protocol").unwrap_or_else(|| "?".into()))
        };
        let mut out: Vec<crate::report::PairStat> = all
            .iter()
            .filter(|s| get(s, "type").as_deref() == Some("candidate-pair"))
            .map(|p| crate::report::PairStat {
                local: kind(get(p, "localCandidateId")),
                remote: kind(get(p, "remoteCandidateId")),
                state: get(p, "state").unwrap_or_default(),
                nominated: Reflect::get(p, &"nominated".into())
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                sent: num(p, "requestsSent").unwrap_or(0.0) as u32,
                answered: num(p, "responsesReceived").unwrap_or(0.0) as u32,
                received: num(p, "requestsReceived").unwrap_or(0.0) as u32,
                replied: num(p, "responsesSent").unwrap_or(0.0) as u32,
                rtt_ms: num(p, "currentRoundTripTime").map(|t| t * 1000.0),
            })
            .collect();
        out.sort_by_key(|p| std::cmp::Reverse(p.sent + p.received));
        out.truncate(16);
        out
    }

    async fn stats(&self) -> Option<Vec<JsValue>> {
        let rep = JsFuture::from(self.pc.get_stats()).await.ok()?;
        let values: Function = Reflect::get(&rep, &"values".into()).ok()?.into();
        let it = js_sys::try_iter(&values.call0(&rep).ok()?).ok()??;
        let mut all = vec![];
        for v in it {
            all.push(v.ok()?);
        }
        Some(all)
    }

    /// The pair carrying the channel, in full, for this device's own page: each end's
    /// candidate type, protocol, address and port, and for a TURN candidate the transport
    /// it reaches the TURN server over (udp, tcp or tls) and the server URL. Never sent to
    /// the Worker.
    pub async fn path_detail(&self) -> Option<serde_json::Value> {
        let all = self.stats().await?;
        let get =
            |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok().and_then(|v| v.as_string());
        let num = |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok().and_then(|v| v.as_f64());
        let flag = |o: &JsValue, k: &str| {
            Reflect::get(o, &k.into())
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        // The transport's selectedCandidatePairId where the browser gives it, else the
        // nominated pair that succeeded.
        let sel_id = all
            .iter()
            .find(|s| get(s, "type").as_deref() == Some("transport"))
            .and_then(|t| get(t, "selectedCandidatePairId"));
        let pair = all.iter().find(|s| {
            get(s, "type").as_deref() == Some("candidate-pair")
                && match &sel_id {
                    Some(id) => get(s, "id").as_deref() == Some(id.as_str()),
                    None => {
                        get(s, "state").as_deref() == Some("succeeded")
                            && (flag(s, "nominated") || flag(s, "selected"))
                    }
                }
        })?;
        let cand = |id: Option<String>| -> serde_json::Value {
            let Some(c) =
                id.and_then(|id| all.iter().find(|s| get(s, "id").as_deref() == Some(&id)))
            else {
                return serde_json::Value::Null;
            };
            serde_json::json!({
                "type": get(c, "candidateType"),
                "protocol": get(c, "protocol"),
                "address": get(c, "address").or_else(|| get(c, "ip")),
                "port": num(c, "port"),
                "relay_protocol": get(c, "relayProtocol"),
                "url": get(c, "url"),
                "network": get(c, "networkType"),
            })
        };
        Some(serde_json::json!({
            "local": cand(get(pair, "localCandidateId")),
            "remote": cand(get(pair, "remoteCandidateId")),
            "rtt_ms": num(pair, "currentRoundTripTime").map(|t| t * 1000.0),
        }))
    }

    /// Local and remote candidate types of the selected pair, from getStats().
    pub async fn selected_pair(&self) -> Option<(String, String)> {
        let all = self.stats().await?;
        let get =
            |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok().and_then(|v| v.as_string());
        let pair = all.iter().find(|s| {
            get(s, "type").as_deref() == Some("candidate-pair")
                && get(s, "state").as_deref() == Some("succeeded")
                && (Reflect::get(s, &"nominated".into())
                    .ok()
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                    || Reflect::get(s, &"selected".into())
                        .ok()
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false))
        })?;
        let ty = |id: Option<String>| {
            let id = id?;
            all.iter()
                .find(|s| get(s, "id").as_deref() == Some(&id))
                .and_then(|s| get(s, "candidateType"))
        };
        Some((
            ty(get(pair, "localCandidateId"))?,
            ty(get(pair, "remoteCandidateId"))?,
        ))
    }
}

//! The connection report: which routes were tried, which worked, which was used.
//!
//! The same shape is POSTed to the Worker (`/p/<room>/report`), which keeps it as
//! metadata-only telemetry, and shown to the user.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteState {
    /// Works and is in use.
    Selected,
    /// Works, standing by.
    Ok,
    /// The network stopped it (e.g. a firewall or proxy).
    Blocked,
    /// Tried and failed for some other reason.
    Failed,
    /// Not tried (not configured, or not needed).
    Skipped,
    /// Still being tried.
    Pending,
    /// Tried, but this side can't see how it went (the peer's report may say).
    Unknown,
}

/// Where the session is in its connection state machine.
///
/// ```text
///            pair + relay up                 a direct route carries the session
///   (start) ───────────────▶ relay ──▶ upgrading ──────────────────────────▶ direct | turn
///                               ▲          │ every route failed                   │
///                               │          ▼                                      │ path lost
///                               └──── relay-only ◀────────────────────────────────┘
///                                 (retries with backoff, and on network change)
/// ```
/// Any state goes to `closed` when the session ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnState {
    /// On the Worker relay; no direct route tried yet.
    #[default]
    Relay,
    /// On the relay, trying a direct route (WebRTC, or iroh's direct UDP).
    Upgrading,
    /// A direct path carries the session: WebRTC host/reflexive pair, or iroh direct UDP.
    Direct,
    /// WebRTC through a TURN server carries the session.
    Turn,
    /// Every direct route failed or was lost; still on the relay and will try again.
    RelayOnly,
    /// The session ended.
    Closed,
}

impl ConnState {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnState::Relay => "relay",
            ConnState::Upgrading => "upgrading",
            ConnState::Direct => "direct",
            ConnState::Turn => "turn",
            ConnState::RelayOnly => "relay-only",
            ConnState::Closed => "closed",
        }
    }
}

/// One step through the state machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateChange {
    pub state: ConnState,
    /// Milliseconds since the session started.
    pub at_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// What ICE gathered on each side in the latest WebRTC attempt, e.g. "host/udp",
/// "host-mdns/udp" (address hidden behind a .local name), "srflx/udp", "relay/udp".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IceSummary {
    /// Whether the Worker handed out TURN credentials: "cloudflare", "none", "unavailable".
    pub turn: String,
    pub local: Vec<String>,
    pub remote: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    /// e.g. "relay-websocket", "relay-polling", "webrtc-direct", "webrtc-turn".
    pub route: String,
    pub state: RouteState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// When the route reached this state, in milliseconds since the session started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionReport {
    /// "b2b" (binary to binary), "b2w" (binary and browser) or "w2w" (two browsers).
    pub pairing: String,
    /// "binary" or "browser": this end.
    pub side: String,
    /// "host" (showed the code) or "join" (typed it).
    pub role: String,
    /// Route the session started on.
    pub started_on: String,
    /// Route in use when the report was made.
    pub selected: String,
    /// Time from starting to connect until the first byte came back over the session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<f64>,
    /// Time from session start until the direct (WebRTC) path carried the session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_ms: Option<f64>,
    pub routes: Vec<Route>,
    /// TLS key exchange the QUIC handshake agreed on: "X25519MLKEM768" (post-quantum
    /// hybrid) when both ends support it, otherwise a classical group such as "X25519".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_exchange: Option<String>,
    /// Current state, and the way it got there (latest 24 steps).
    #[serde(default)]
    pub state: ConnState,
    #[serde(default)]
    pub history: Vec<StateChange>,
    /// WebRTC attempts made so far (this side offered or answered).
    #[serde(default)]
    pub webrtc_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice: Option<IceSummary>,
    /// ICE candidate pairs of the latest WebRTC attempt, with the checks each way
    /// (browser side only; the native WebRTC stack doesn't report them). No addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairs: Vec<PairStat>,
    /// One line on whether a direct (non-TURN) pair worked, and if not which way the
    /// checks were lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_verdict: Option<String>,
    /// Why, where it can tell: an unresolved .local name (mDNS), or two devices behind
    /// one public address whose router doesn't loop traffic back (no hairpin).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_notes: Vec<String>,
    /// How this side reached the TURN server for the pair in use: "udp", "tcp" or "tls".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_transport: Option<String>,
    /// Direct-only WebRTC retries made while TURN carried the session.
    #[serde(default)]
    pub direct_probes: u32,
    /// When the session started, for the routes' `at_ms`. Not sent anywhere.
    #[serde(skip)]
    pub t0: Option<web_time::Instant>,
}

/// One ICE candidate pair, from getStats(): its kind each end, its state, and the
/// connectivity checks each way. "sent"/"answered" are our checks and the replies we
/// got; "received"/"replied" are their checks reaching us and our replies to them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PairStat {
    /// e.g. "srflx/udp"
    pub local: String,
    pub remote: String,
    /// "succeeded", "in-progress", "failed", "waiting", "frozen"
    pub state: String,
    #[serde(default)]
    pub nominated: bool,
    #[serde(default)]
    pub sent: u32,
    #[serde(default)]
    pub answered: u32,
    #[serde(default)]
    pub received: u32,
    #[serde(default)]
    pub replied: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

impl PairStat {
    /// Neither end is a TURN relay.
    pub fn is_direct(&self) -> bool {
        !self.local.starts_with("relay") && !self.remote.starts_with("relay")
    }
}

/// Which way direct checks get lost, and why where it can tell.
/// `remote_kinds` are the candidate kinds the other side offered ("host-mdns", "srflx"...),
/// `same_public_ip` whether both sides' reflexive addresses are the same IP.
pub fn diagnose_direct(
    pairs: &[PairStat],
    remote_kinds: &[String],
    same_public_ip: Option<bool>,
) -> (String, Vec<String>) {
    let mut notes = vec![];
    let direct: Vec<&PairStat> = pairs.iter().filter(|p| p.is_direct()).collect();
    let has_kind = |k: &str| remote_kinds.iter().any(|x| x.starts_with(k));
    // mDNS: they offered a hidden local address, but no pair uses a plain one of theirs.
    if has_kind("host-mdns")
        && !has_kind("host/")
        && !pairs.iter().any(|p| p.remote.starts_with("host"))
    {
        notes.push("couldn't resolve the other device's .local name (mDNS), so its local address was unusable".into());
    }
    let sent: u32 = direct.iter().map(|p| p.sent).sum();
    let answered: u32 = direct.iter().map(|p| p.answered).sum();
    let received: u32 = direct.iter().map(|p| p.received).sum();
    let srflx_lost =
        direct.iter().any(|p| {
            p.local.starts_with("srflx")
                && p.remote.starts_with("srflx")
                && p.sent > 0
                && p.answered == 0
        }) || (direct.iter().any(|p| p.remote.starts_with("srflx")) && answered == 0 && sent > 0);
    if same_public_ip == Some(true) {
        if srflx_lost {
            notes.push("both devices share one public address and the router doesn't loop traffic back to itself (no NAT hairpin)".into());
        } else {
            notes.push("both devices share one public address (same network)".into());
        }
    }
    let verdict = if pairs.is_empty() {
        "no candidate pairs to check".to_string()
    } else if direct.iter().any(|p| p.state == "succeeded") {
        if direct.iter().any(|p| p.state == "succeeded" && p.nominated) {
            "a direct pair works and carries the channel".to_string()
        } else {
            "a direct pair works, but TURN was chosen".to_string()
        }
    } else if direct.is_empty() {
        "no direct pair to try: every pair goes through TURN".to_string()
    } else if sent == 0 && received == 0 {
        "no direct checks were sent either way".to_string()
    } else if answered == 0 && received == 0 {
        "blocked both ways: our checks got no answer and theirs never reached us".to_string()
    } else if received > 0 && answered == 0 {
        "their checks reach us, but ours never reach them".to_string()
    } else if answered > 0 && received == 0 {
        "our checks reach them, but theirs never reach us".to_string()
    } else {
        "checks get through both ways but no direct pair finished".to_string()
    };
    (verdict, notes)
}

impl ConnectionReport {
    pub fn set(
        &mut self,
        route: &str,
        state: RouteState,
        reason: Option<String>,
        rtt_ms: Option<f64>,
    ) {
        let now = self.t0.map(|t| t.elapsed().as_secs_f64() * 1000.0);
        let mut r = Route {
            route: route.into(),
            state,
            reason,
            rtt_ms,
            at_ms: now,
        };
        if let Some(e) = self.routes.iter_mut().find(|x| x.route == route) {
            // Keep the time the route first reached this state.
            if e.state == state {
                r.at_ms = e.at_ms.or(now);
            }
            *e = r;
        } else {
            self.routes.push(r);
        }
    }

    /// Move to `to`. Returns false (and records nothing) if already there.
    pub fn transition(&mut self, to: ConnState, why: Option<String>) -> bool {
        if self.state == to && !self.history.is_empty() {
            return false;
        }
        let at_ms = self
            .t0
            .map(|t| t.elapsed().as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        self.state = to;
        let why = why.map(|w| {
            if w.chars().count() > 120 {
                w.chars().take(119).chain(['…']).collect()
            } else {
                w
            }
        });
        self.history.push(StateChange {
            state: to,
            at_ms,
            why,
        });
        if self.history.len() > 24 {
            self.history.remove(0);
        }
        true
    }

    /// One line per route, for logs and the CLI.
    pub fn pretty(&self) -> String {
        let mut s = format!(
            "connection report ({} {}): {}, started on {}, now on {}",
            self.role,
            self.side,
            self.state.as_str(),
            self.started_on,
            self.selected
        );
        if let Some(t) = self.first_byte_ms {
            s += &format!(", first byte {t:.0} ms");
        }
        if let Some(t) = self.upgrade_ms {
            s += &format!(", upgraded after {t:.0} ms");
        }
        if let Some(kx) = &self.key_exchange {
            s += &format!(", key exchange {kx}");
        }
        for r in &self.routes {
            s += &format!(
                "\n  {:<16} {:<9}",
                r.route,
                format!("{:?}", r.state).to_lowercase()
            );
            if let Some(rtt) = r.rtt_ms {
                s += &format!(" rtt {rtt:.1} ms");
            }
            if let Some(why) = &r.reason {
                s += &format!("  ({why})");
            }
        }
        if let Some(t) = &self.turn_transport {
            s += &format!("\n  turn transport: {t}");
        }
        if let Some(v) = &self.direct_verdict {
            s += &format!("\n  direct: {v}");
            for n in &self.direct_notes {
                s += &format!("; {n}");
            }
        }
        for p in &self.pairs {
            s += &format!(
                "\n    pair {} -> {} {}{} sent {} answered {} received {} replied {}",
                p.local,
                p.remote,
                p.state,
                if p.nominated { " (nominated)" } else { "" },
                p.sent,
                p.answered,
                p.received,
                p.replied
            );
        }
        if let Some(ice) = &self.ice {
            s += &format!(
                "\n  ice: turn {}, local [{}], remote [{}]",
                ice.turn,
                ice.local.join(" "),
                ice.remote.join(" ")
            );
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_carry_when_they_changed() {
        let mut r = ConnectionReport {
            t0: Some(web_time::Instant::now()),
            ..Default::default()
        };
        r.set("webrtc", RouteState::Pending, None, None);
        let first = r.routes[0].at_ms.expect("timed");
        std::thread::sleep(std::time::Duration::from_millis(20));
        r.set(
            "webrtc",
            RouteState::Pending,
            Some("still trying".into()),
            None,
        );
        assert_eq!(r.routes[0].at_ms, Some(first), "same state keeps its time");
        r.set("webrtc", RouteState::Ok, None, None);
        assert!(
            r.routes[0].at_ms.unwrap() >= first + 15.0,
            "a new state gets a new time"
        );
        let json = serde_json::to_value(&r).unwrap();
        assert!(json.get("t0").is_none());
        assert!(json["routes"][0]["at_ms"].is_number());
    }

    fn pair(l: &str, r: &str, state: &str, sent: u32, answered: u32, received: u32) -> PairStat {
        PairStat {
            local: l.into(),
            remote: r.into(),
            state: state.into(),
            sent,
            answered,
            received,
            ..Default::default()
        }
    }

    #[test]
    fn diagnoses_direction_and_cause() {
        let kinds = vec![
            "host-mdns/udp".to_string(),
            "srflx/udp".into(),
            "relay/udp".into(),
        ];
        // Calum's case: TURN works, srflx to srflx gets nothing either way, same public IP.
        let pairs = vec![
            pair("relay/udp", "srflx/udp", "succeeded", 3, 3, 2),
            pair("srflx/udp", "srflx/udp", "in-progress", 6, 0, 0),
        ];
        let (v, notes) = diagnose_direct(&pairs, &kinds, Some(true));
        assert!(v.starts_with("blocked both ways"), "{v}");
        assert!(notes.iter().any(|n| n.contains("mDNS")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("hairpin")), "{notes:?}");
        // One way only.
        let (v, _) = diagnose_direct(
            &[pair("srflx/udp", "srflx/udp", "in-progress", 5, 0, 4)],
            &kinds,
            None,
        );
        assert!(v.starts_with("their checks reach us"), "{v}");
        let (v, _) = diagnose_direct(
            &[pair("host/udp", "prflx/udp", "succeeded", 2, 2, 2)],
            &kinds,
            None,
        );
        assert!(v.contains("TURN was chosen"), "{v}");
    }

    #[test]
    fn state_machine_records_each_change_once() {
        let mut r = ConnectionReport {
            t0: Some(web_time::Instant::now()),
            ..Default::default()
        };
        assert!(r.transition(ConnState::Relay, None));
        assert!(
            !r.transition(ConnState::Relay, None),
            "same state twice is one step"
        );
        assert!(r.transition(ConnState::Upgrading, Some("webrtc attempt 1".into())));
        assert!(r.transition(ConnState::Turn, None));
        assert_eq!(r.history.len(), 3);
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["state"], "turn");
        assert_eq!(json["history"][1]["state"], "upgrading");
        for _ in 0..30 {
            r.transition(ConnState::RelayOnly, None);
            r.transition(ConnState::Upgrading, None);
        }
        assert_eq!(r.history.len(), 24, "history is capped");
    }
}

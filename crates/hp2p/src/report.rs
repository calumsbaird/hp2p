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
    /// When the session started, for the routes' `at_ms`. Not sent anywhere.
    #[serde(skip)]
    pub t0: Option<web_time::Instant>,
}

impl ConnectionReport {
    pub fn set(&mut self, route: &str, state: RouteState, reason: Option<String>, rtt_ms: Option<f64>) {
        let now = self.t0.map(|t| t.elapsed().as_secs_f64() * 1000.0);
        let mut r = Route { route: route.into(), state, reason, rtt_ms, at_ms: now };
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
        let at_ms = self.t0.map(|t| t.elapsed().as_secs_f64() * 1000.0).unwrap_or(0.0);
        self.state = to;
        let why = why.map(|w| if w.chars().count() > 120 { w.chars().take(119).chain(['…']).collect() } else { w });
        self.history.push(StateChange { state: to, at_ms, why });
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
            s += &format!("\n  {:<16} {:<9}", r.route, format!("{:?}", r.state).to_lowercase());
            if let Some(rtt) = r.rtt_ms {
                s += &format!(" rtt {rtt:.1} ms");
            }
            if let Some(why) = &r.reason {
                s += &format!("  ({why})");
            }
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
        let mut r = ConnectionReport { t0: Some(web_time::Instant::now()), ..Default::default() };
        r.set("webrtc", RouteState::Pending, None, None);
        let first = r.routes[0].at_ms.expect("timed");
        std::thread::sleep(std::time::Duration::from_millis(20));
        r.set("webrtc", RouteState::Pending, Some("still trying".into()), None);
        assert_eq!(r.routes[0].at_ms, Some(first), "same state keeps its time");
        r.set("webrtc", RouteState::Ok, None, None);
        assert!(r.routes[0].at_ms.unwrap() >= first + 15.0, "a new state gets a new time");
        let json = serde_json::to_value(&r).unwrap();
        assert!(json.get("t0").is_none());
        assert!(json["routes"][0]["at_ms"].is_number());
    }

    #[test]
    fn state_machine_records_each_change_once() {
        let mut r = ConnectionReport { t0: Some(web_time::Instant::now()), ..Default::default() };
        assert!(r.transition(ConnState::Relay, None));
        assert!(!r.transition(ConnState::Relay, None), "same state twice is one step");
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

//! A short, human description of a device ("Safari 26 on iPhone", "hp2p app on Linux"),
//! swapped once a session is up so each side's saved pairing can say what the other is.
//! Only the browser family, its major version and the OS family: nothing that identifies
//! the person.

/// Longest description accepted from the peer.
pub const MAX_LEN: usize = 60;

fn major_after(ua: &str, token: &str) -> Option<String> {
    let rest = &ua[ua.find(token)? + token.len()..];
    let v: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!v.is_empty()).then_some(v)
}

/// "Browser N on OS" from a user agent string.
pub fn describe_user_agent(ua: &str) -> String {
    let os = if ua.contains("iPhone") {
        "iPhone"
    } else if ua.contains("iPad") {
        "iPad"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        "Mac"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        ""
    };
    // Order matters: most browsers also say "Chrome" or "Safari".
    let browsers: [(&str, &[&str]); 8] = [
        ("DuckDuckGo", &["Ddg/", "DuckDuckGo/"]),
        ("Edge", &["EdgiOS/", "EdgA/", "Edg/"]),
        ("Opera", &["OPiOS/", "OPR/"]),
        ("Samsung Internet", &["SamsungBrowser/"]),
        ("Firefox", &["FxiOS/", "Firefox/"]),
        ("Chrome", &["CriOS/", "Chrome/"]),
        ("Safari", &["Version/"]),
        ("Safari", &["Safari/"]),
    ];
    let mut name = String::from("Browser");
    for (b, tokens) in browsers {
        if let Some(t) = tokens.iter().find(|t| ua.contains(**t)) {
            name = match major_after(ua, t) {
                Some(v) if b != "Safari" || *t == "Version/" => format!("{b} {v}"),
                _ => b.to_string(),
            };
            break;
        }
    }
    if os.is_empty() {
        name
    } else {
        format!("{name} on {os}")
    }
}

/// Keep a description from the peer short and printable.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_common_browsers() {
        let cases = [
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6 Mobile/15E148 Safari/604.1 Ddg/26.6",
                "DuckDuckGo 26 on iPhone",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.6 Mobile/15E148 Safari/604.1",
                "Safari 26 on iPhone",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
                "Chrome 158 on Linux",
            ),
            (
                "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36",
                "Chrome 158 on Android",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0",
                "Edge 158 on Windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 15.1; rv:146.0) Gecko/20100101 Firefox/146.0",
                "Firefox 146 on Mac",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0 Mobile/15E148 Safari/604.1",
                "Chrome 158 on iPhone",
            ),
            ("something else", "Browser"),
        ];
        for (ua, want) in cases {
            assert_eq!(describe_user_agent(ua), want, "{ua}");
        }
    }

    #[test]
    fn cleans_peer_text() {
        assert_eq!(clean("Safari on iPhone\n\u{7}"), "Safari on iPhone");
        assert_eq!(clean(&"x".repeat(200)).len(), MAX_LEN);
    }
}

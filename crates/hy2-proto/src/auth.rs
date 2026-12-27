//! The HTTP/3 authentication exchange.

pub const URL_HOST: &str = "hysteria";
pub const URL_PATH: &str = "/auth";
pub const HEADER_AUTH: &str = "hysteria-auth";
pub const HEADER_UDP: &str = "hysteria-udp";
pub const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const HEADER_PADDING: &str = "hysteria-padding";
pub const STATUS_AUTH_OK: u16 = 233;

/// Client to server authentication request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    pub auth: String,
    /// Client receive rate in bytes per second, 0 = unknown.
    pub rx: u64,
}

/// Server to client authentication response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    pub udp_enabled: bool,
    /// Server receive rate in bytes per second, 0 = unlimited.
    pub rx: u64,
    /// Server asks the client to run its own congestion control.
    pub rx_auto: bool,
}

impl AuthRequest {
    pub fn to_headers(&self) -> Vec<(String, String)> {
        vec![
            (HEADER_AUTH.into(), self.auth.clone()),
            (HEADER_CC_RX.into(), self.rx.to_string()),
            (HEADER_PADDING.into(), crate::padding::AUTH_REQUEST.generate()),
        ]
    }

    pub fn from_headers<'a>(mut get: impl FnMut(&str) -> Option<&'a str>) -> Self {
        AuthRequest {
            auth: get(HEADER_AUTH).unwrap_or_default().to_string(),
            rx: get(HEADER_CC_RX).and_then(|v| v.parse().ok()).unwrap_or(0),
        }
    }
}

impl AuthResponse {
    pub fn to_headers(&self) -> Vec<(String, String)> {
        vec![
            (HEADER_UDP.into(), self.udp_enabled.to_string()),
            (
                HEADER_CC_RX.into(),
                if self.rx_auto { "auto".into() } else { self.rx.to_string() },
            ),
            (HEADER_PADDING.into(), crate::padding::AUTH_RESPONSE.generate()),
        ]
    }

    pub fn from_headers<'a>(mut get: impl FnMut(&str) -> Option<&'a str>) -> Self {
        let udp = get(HEADER_UDP).map(parse_go_bool).unwrap_or(false);
        let rx = get(HEADER_CC_RX).unwrap_or_default();
        if rx == "auto" {
            AuthResponse { udp_enabled: udp, rx: 0, rx_auto: true }
        } else {
            AuthResponse { udp_enabled: udp, rx: rx.parse().unwrap_or(0), rx_auto: false }
        }
    }
}

/// `strconv.ParseBool` semantics.
fn parse_go_bool(v: &str) -> bool {
    matches!(v, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

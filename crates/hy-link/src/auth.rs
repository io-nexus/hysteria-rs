//! Adapters from `hy-identity` credentials to `hy2` server traits.

use hy_identity::DeviceRegistry;
use std::net::SocketAddr;
use std::sync::Arc;

/// Device-level authentication and per-device target allow lists.
#[derive(Clone)]
pub struct DeviceAuth(pub Arc<DeviceRegistry>);

impl hy2::Authenticator for DeviceAuth {
    fn authenticate(&self, _: SocketAddr, auth: &str, _: u64) -> Option<String> {
        self.0.verify(auth)
    }
}

impl hy2::ConnectPolicy for DeviceAuth {
    fn allow_tcp(&self, id: &str, addr: &str) -> bool {
        self.0.allows(id, addr)
    }
    fn allow_udp(&self, id: &str, addr: &str) -> bool {
        self.0.allows(id, addr)
    }
}

/// Shared password with a server-wide allow list. The password cannot tell
/// devices apart, so the list applies to everyone.
pub struct SharedPolicy(pub Vec<String>);

impl hy2::ConnectPolicy for SharedPolicy {
    fn allow_tcp(&self, _: &str, addr: &str) -> bool {
        hy_identity::devices::target_allowed(&self.0, addr)
    }
    fn allow_udp(&self, _: &str, addr: &str) -> bool {
        hy_identity::devices::target_allowed(&self.0, addr)
    }
}

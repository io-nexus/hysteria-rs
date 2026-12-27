//! Minimal server for interop tests.
//! HY2_LISTEN=127.0.0.1:443 HY2_CERT=server.crt HY2_KEY=server.key HY2_AUTH=<password>
use hy2::server::PasswordAuth;
use hy2::{Server, ServerConfig};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into())).init();
    let cert = std::fs::read_to_string(std::env::var("HY2_CERT").unwrap()).unwrap();
    let key = std::fs::read_to_string(std::env::var("HY2_KEY").unwrap()).unwrap();
    let (chain, key) = hy2::tls::parse_pem(&cert, &key).unwrap();
    let cfg = ServerConfig::new(chain, key, Arc::new(PasswordAuth(std::env::var("HY2_AUTH").unwrap())));
    let srv = Server::bind(cfg, std::env::var("HY2_LISTEN").unwrap().parse().unwrap()).await.unwrap();
    println!("listening on {}", srv.local_addr().unwrap());
    srv.serve().await;
}

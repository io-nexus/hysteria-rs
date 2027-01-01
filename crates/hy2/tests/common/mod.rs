use hy2::{Server, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;

pub fn cert() -> (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
) {
    let ss = hy2::tls::generate_self_signed(&["hysteria-rs.test".into()]).unwrap();
    let pin = hy2::tls::cert_sha256(&ss.cert_der);
    (
        vec![CertificateDer::from(ss.cert_der)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ss.key_der)),
        pin,
    )
}

pub async fn start(auth: Arc<dyn hy2::Authenticator>) -> (Arc<Server>, SocketAddr, [u8; 32]) {
    let (chain, key, pin) = cert();
    let srv = Arc::new(
        Server::bind(
            ServerConfig::new(chain, key, auth),
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .unwrap(),
    );
    let addr = srv.local_addr().unwrap();
    let s = srv.clone();
    tokio::spawn(async move { s.serve().await });
    (srv, addr, pin)
}

pub async fn echo_tcp() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    a
}

//! TLS helpers: certificate pinning, self-signed certificates and rustls
//! configuration for Hysteria (TLS 1.3, ALPN "h3").

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const ALPN_H3: &[u8] = b"h3";

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// SHA-256 of a DER certificate, the value Hysteria calls `pinSHA256`.
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// Parse a pin in hex, optionally with ':' separators (as printed by
/// `openssl x509 -fingerprint -sha256`).
pub fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let clean: String = s.chars().filter(|c| *c != ':' && *c != '-').collect::<String>().to_ascii_lowercase();
    hex::decode(clean).ok()?.try_into().ok()
}

pub fn format_pin(pin: &[u8; 32]) -> String {
    hex::encode(pin)
}

/// How the client verifies the server certificate.
#[derive(Clone, Debug)]
pub enum ServerVerify {
    /// Standard WebPKI verification against Mozilla's roots.
    WebPki,
    /// Accept only a leaf certificate with this SHA-256. Name and chain are
    /// not checked; this is what device pairing uses.
    Pin([u8; 32]),
    /// Accept anything. Only for tests.
    InsecureSkipVerify,
}

#[derive(Debug)]
struct PinVerifier {
    pin: Option<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>, _o: &[u8], _now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        match self.pin {
            None => Ok(ServerCertVerified::assertion()),
            Some(pin) if cert_sha256(end_entity) == pin => Ok(ServerCertVerified::assertion()),
            Some(_) => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)),
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client_config(verify: &ServerVerify) -> Result<rustls::ClientConfig, rustls::Error> {
    let p = provider();
    let builder = rustls::ClientConfig::builder_with_provider(p.clone()).with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut cfg = match verify {
        ServerVerify::WebPki => {
            let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        ServerVerify::Pin(pin) => builder.dangerous().with_custom_certificate_verifier(Arc::new(PinVerifier { pin: Some(*pin), provider: p })).with_no_client_auth(),
        ServerVerify::InsecureSkipVerify => builder.dangerous().with_custom_certificate_verifier(Arc::new(PinVerifier { pin: None, provider: p })).with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
    Ok(cfg)
}

pub fn server_config(chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<rustls::ServerConfig, rustls::Error> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![ALPN_H3.to_vec()];
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

#[derive(Debug)]
struct StrictSni(Arc<dyn rustls::server::ResolvesServerCert>);

impl rustls::server::ResolvesServerCert for StrictSni {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = ServerName::try_from(hello.server_name()?.to_owned()).ok()?;
        let key = self.0.resolve(hello)?;
        let leaf = rustls::server::ParsedCertificate::try_from(key.end_entity_cert().ok()?).ok()?;
        rustls::client::verify_server_name(&leaf, &name).ok()?;
        Some(key)
    }
}

pub(crate) fn require_sni(cfg: &mut rustls::ServerConfig) {
    cfg.cert_resolver = Arc::new(StrictSni(cfg.cert_resolver.clone()));
}

/// Device invites use this name with a pinned certificate, even when the
/// administrator issued that certificate with a custom subject name.
pub const DEVICE_SNI: &str = "hysteria";

#[derive(Debug)]
struct SharedSni {
    device: Arc<dyn rustls::server::ResolvesServerCert>,
    proxy: StrictSni,
}

impl rustls::server::ResolvesServerCert for SharedSni {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if hello.server_name()?.eq_ignore_ascii_case(DEVICE_SNI) {
            self.device.resolve(hello)
        } else {
            self.proxy.resolve(hello)
        }
    }
}

pub(crate) fn share_proxy(
    cfg: &mut rustls::ServerConfig,
    proxy: &crate::ServerConfig,
) -> Result<(), rustls::Error> {
    let tls = server_config(proxy.cert_chain.clone(), proxy.key.clone_key())?;
    let leaf = rustls::server::ParsedCertificate::try_from(&proxy.cert_chain[0])?;
    if rustls::client::verify_server_name(&leaf, &ServerName::try_from(DEVICE_SNI).unwrap()).is_ok()
    {
        return Err(rustls::Error::General(
            "proxy certificate overlaps the reserved device SNI".into(),
        ));
    }
    cfg.cert_resolver = Arc::new(SharedSni {
        device: cfg.cert_resolver.clone(),
        proxy: StrictSni(tls.cert_resolver),
    });
    Ok(())
}

/// A freshly generated self-signed ECDSA P-256 certificate.
pub struct SelfSigned {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn generate_self_signed(names: &[String]) -> Result<SelfSigned, rcgen::Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(names.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2124, 1, 1);
    let cert = params.self_signed(&key)?;
    Ok(SelfSigned { cert_der: cert.der().to_vec(), key_der: key.serialize_der(), cert_pem: cert.pem(), key_pem: key.serialize_pem() })
}

/// Parse PEM certificates and the first private key.
pub fn parse_pem(cert_pem: &str, key_pem: &str) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>().map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    if certs.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "no certificate in PEM"));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok((certs, key))
}

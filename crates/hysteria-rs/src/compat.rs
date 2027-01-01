//! A deliberately narrow reader for existing Hysteria 2 password listeners.
//! Never silently drop an unknown option, especially an outbound restriction.
use anyhow::{bail, ensure, Context, Result};
use hy2::{server::PasswordAuth, ConnectPolicy, Server, ServerConfig};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    tls: Tls,
    auth: Auth,
    acl: Acl,
    #[serde(default, rename = "disableUDP")]
    disable_udp: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Tls {
    cert: PathBuf,
    key: PathBuf,
    sni_guard: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    r#type: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acl {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    outbound: String,
    #[serde(default)]
    r#match: String,
}

struct Policy {
    networks: Vec<(IpNet, bool)>,
    fallback: bool,
}

impl Acl {
    fn compile(self) -> Result<Policy> {
        let mut networks = Vec::new();
        let mut rules = self.rules.into_iter();
        while let Some(rule) = rules.next() {
            let allow = match rule.outbound.as_str() {
                "direct" => true,
                "reject" => false,
                _ => bail!("unsupported ACL outbound"),
            };
            if rule.r#match.is_empty() {
                ensure!(rules.len() == 0, "unconditional ACL rule must be last");
                return Ok(Policy {
                    networks,
                    fallback: allow,
                });
            }
            for term in rule.r#match.split("||") {
                let cidr = term
                    .trim()
                    .strip_prefix("cidr(\"")
                    .and_then(|s| s.strip_suffix("\")"))
                    .context("unsupported ACL expression")?;
                networks.push((cidr.parse().context("invalid ACL prefix")?, allow));
            }
        }
        bail!("ACL requires an explicit final outbound")
    }
}

impl ConnectPolicy for Policy {
    fn allow_tcp(&self, _: &str, _: &str) -> bool {
        true
    }
    fn allow_udp(&self, _: &str, _: &str) -> bool {
        true
    }

    fn allow_ip(&self, _: &str, ip: IpAddr) -> bool {
        self.networks
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map_or(self.fallback, |(_, allow)| *allow)
    }
}

fn parse(yaml: &[u8]) -> Result<Config> {
    // A serde error can include the offending value (including credentials).
    let cfg: Config = serde_yaml::from_slice(yaml).map_err(|e| {
        anyhow::anyhow!(
            "invalid or unsupported Hysteria 2 configuration at line {}",
            e.location().map_or(0, |loc| loc.line())
        )
    })?;
    ensure!(cfg.listen.port() != 0, "missing listen port");
    ensure!(
        cfg.tls.sni_guard == "strict",
        "expected strict TLS SNI guard"
    );
    ensure!(
        cfg.auth.r#type == "password" && !cfg.auth.password.is_empty(),
        "expected password authentication"
    );
    Ok(cfg)
}

pub fn load(path: &Path) -> Result<(SocketAddr, ServerConfig)> {
    let cfg = parse(&std::fs::read(path)?)?;
    let policy = cfg.acl.compile()?;
    let (chain, key) = hy2::tls::parse_pem(
        &std::fs::read_to_string(cfg.tls.cert)?,
        &std::fs::read_to_string(cfg.tls.key)?,
    )?;
    let mut opts = ServerConfig::new(chain, key, Arc::new(PasswordAuth(cfg.auth.password)));
    opts.strict_sni = true;
    opts.disable_udp = cfg.disable_udp;
    opts.policy = Arc::new(policy);
    Ok((cfg.listen, opts))
}

pub async fn run(path: &Path, check: bool, listen: Option<SocketAddr>, no_gso: bool) -> Result<()> {
    let (addr, mut opts) = load(path)?;
    if check {
        hy2::tls::server_config(opts.cert_chain, opts.key.clone_key())?;
        eprintln!("Hysteria 2 configuration and key validated");
        return Ok(());
    }
    opts.quic.enable_gso = !no_gso;
    let server = Server::bind(opts, listen.unwrap_or(addr)).await?;
    eprintln!("serving Hysteria 2 on udp {}", server.local_addr()?);
    tokio::select! {
        _ = server.serve() => bail!("QUIC endpoint closed"),
        _ = super::shutdown_signal() => server.close(),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"listen: 127.0.0.1:443
tls: {cert: test.crt, key: test.key, sniGuard: strict}
auth: {type: password, password: sample}
acl:
  rules:
    - outbound: direct
      match: cidr("192.168.1.0/24") || cidr("fd01::/48")
    - outbound: reject
      match: cidr("192.168.0.0/16") || cidr("fc00::/7")
    - outbound: direct
"#;

    #[test]
    fn compat_ordered_acl() {
        let policy = parse(CONFIG.as_bytes()).unwrap().acl.compile().unwrap();
        for (ip, expected) in [
            ("192.168.1.1", true),
            ("192.168.2.1", false),
            ("fd01::1", true),
            ("fd02::1", false),
            ("192.0.2.1", true),
        ] {
            assert_eq!(policy.allow_ip("user", ip.parse().unwrap()), expected);
        }
    }

    #[test]
    fn compat_unsupported_config_is_not_ignored() {
        for (from, to) in [
            ("type: password", "type: other"),
            ("strict", "disable"),
            ("password: sample", "passwd: sample"),
            ("rules:", "extra: sample\n  rules:"),
        ] {
            let err = parse(CONFIG.replace(from, to).as_bytes()).err().unwrap();
            assert!(!err.to_string().contains("sample"));
        }
        for (from, to) in [
            ("||", "&&"),
            ("cidr", "domain"),
            ("reject", "other"),
            ("/24", "/56"),
        ] {
            assert!(parse(CONFIG.replace(from, to).as_bytes())
                .unwrap()
                .acl
                .compile()
                .is_err());
        }
        assert!(parse(
            CONFIG
                .trim_end_matches("    - outbound: direct\n")
                .as_bytes()
        )
        .unwrap()
        .acl
        .compile()
        .is_err());
    }
}

use clap::{Args, ValueEnum};
use hy_link::{RunningServer, ServeOptions};
use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Profile {
    Minimal,
    Light,
    Standard,
    Performance,
}

#[derive(Clone, Copy, ValueEnum)]
enum Gso {
    Auto,
    On,
    Off,
}

#[derive(Args)]
pub struct Resources {
    /// Runtime and per-connection QUIC budgets.
    #[arg(long, value_enum, default_value = "standard")]
    profile: Profile,
    /// Send individual UDP datagrams (alias for --gso off).
    #[arg(long, conflicts_with = "gso")]
    no_gso: bool,
    /// Allow UDP segmentation (default on); auto uses local tunnel hints, not a probe.
    #[arg(long, value_enum)]
    gso: Option<Gso>,
    /// Exit after N seconds without an authenticated connection.
    #[arg(long)]
    idle_exit_secs: Option<NonZeroU32>,
    /// Cap open QUIC connections, including handshakes.
    #[arg(long)]
    max_connections: Option<NonZeroUsize>,
    /// Report aggregate connection counts and process memory to stderr.
    #[arg(long)]
    resource_stats: bool,
}

fn tunnel_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]),
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn tunnel_interface(name: &str) -> bool {
    ["tailscale", "tun", "tap", "wg", "wireguard", "zt", "ppp", "gre"]
        .iter().any(|prefix| name.starts_with(prefix))
}

fn risky_path(ip: IpAddr) -> bool {
    tunnel_address(ip) || std::path::Path::new("/etc/openwrt_release").exists()
        || std::fs::read_dir("/sys/class/net").is_ok_and(|mut entries| {
            entries.any(|entry| entry.is_ok_and(|e| tunnel_interface(&e.file_name().to_string_lossy())))
        })
}

impl Resources {
    pub fn workers(&self) -> Option<usize> {
        match self.profile {
            Profile::Minimal => Some(1),
            Profile::Light => Some(2),
            _ => None,
        }
    }

    pub fn apply(&self, opts: &mut ServeOptions) {
        const MIB: u32 = 1024 * 1024;
        opts.max_connections = self.max_connections.map(NonZeroUsize::get);
        let q = &mut opts.quic;
        q.enable_gso = match self.gso {
            None => !self.no_gso,
            Some(Gso::Auto) => !risky_path(opts.listen.ip()),
            Some(Gso::On) => true,
            Some(Gso::Off) => false,
        };
        let (stream, total, streams, datagram) = match self.profile {
            Profile::Minimal => (MIB / 4, MIB, 8, Some(64 * 1024)),
            Profile::Light => (MIB, 4 * MIB, 32, Some(256 * 1024)),
            Profile::Standard => return,
            Profile::Performance => (16 * MIB, 64 * MIB, 2048, None),
        };
        q.stream_receive_window = stream;
        q.receive_window = total;
        q.send_window = Some(total);
        q.max_incoming_streams = streams;
        q.datagram_buffer = datagram;
    }

    pub async fn wait(&self, srv: Option<&RunningServer>) {
        let idle = async {
            if let Some(secs) = self.idle_exit_secs {
                let duration = Duration::from_secs(secs.get().into());
                if let Some(srv) = srv {
                    srv.server.sessions().wait_idle(duration).await;
                } else {
                    tokio::time::sleep(duration).await;
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        let stats = async {
            let Some(srv) = srv else { return std::future::pending::<()>().await };
            loop {
                let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let number = |key| status.lines().find_map(|line| {
                    line.strip_prefix(key)?.split_whitespace().next()?.parse::<u64>().ok()
                });
                eprintln!("resources {}", serde_json::json!({
                    "profile": self.profile.to_possible_value().unwrap().get_name(),
                    "workers": tokio::runtime::Handle::current().metrics().num_workers(),
                    "open": srv.server.open_connections(),
                    "authenticated": srv.server.sessions().authenticated_count(),
                    "rss_kib": number("VmRSS:"), "peak_kib": number("VmHWM:"), "threads": number("Threads:"),
                }));
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        };
        tokio::select! {
            _ = super::shutdown_signal() => {},
            _ = idle => {},
            _ = stats, if self.resource_stats => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd, ServerCmd};
    use clap::Parser;

    fn runtime(args: &[&str]) -> Resources {
        let cli = Cli::try_parse_from(["hy", "server", "run"].into_iter().chain(args.iter().copied())).unwrap();
        let Cmd::Server(ServerCmd::Run { resources, .. }) = cli.cmd else { unreachable!() };
        resources
    }

    #[test]
    fn profiles_and_tunnel_policy() {
        for (name, workers, stream_kib, total_mib, streams, send_mib) in [
            ("minimal", Some(1), 256, 1, 8, Some(1)),
            ("light", Some(2), 1024, 4, 32, Some(4)),
            ("standard", None, 8192, 20, 1024, None),
            ("performance", None, 16384, 64, 2048, Some(64)),
        ] {
            let res = runtime(&["--profile", name]);
            let mut opts = ServeOptions::default();
            res.apply(&mut opts);
            assert_eq!(res.workers(), workers);
            assert_eq!(opts.quic.stream_receive_window, stream_kib * 1024);
            assert_eq!(opts.quic.receive_window, total_mib << 20);
            assert_eq!(opts.quic.send_window, send_mib.map(|m: u32| m << 20));
            assert_eq!(opts.quic.max_incoming_streams, streams);
        }
        assert!(tunnel_interface("tailscale0") && tunnel_interface("wg0") && !tunnel_interface("eth0"));
        assert!(tunnel_address("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!tunnel_address("100.128.0.1".parse().unwrap()));
        for (args, enabled) in [(&[][..], true), (&["--no-gso"][..], false), (&["--gso=auto"][..], false),
            (&["--gso=on"][..], true), (&["--gso=off"][..], false)] {
            let mut opts = ServeOptions { listen: "100.64.0.1:8443".parse().unwrap(), ..Default::default() };
            runtime(args).apply(&mut opts);
            assert_eq!(opts.quic.enable_gso, enabled);
        }
    }

    #[test]
    fn reject_invalid_limits_and_conflicting_gso() {
        for args in ["--max-connections=0", "--idle-exit-secs=0", "--profile=small", "--gso=on"] {
            assert!(Cli::try_parse_from(["hy", "server", "run", "--no-gso", args]).is_err());
        }
    }
}

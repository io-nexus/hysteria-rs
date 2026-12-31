# hysteria-rs

A Rust implementation of the [Hysteria 2](https://v2.hysteria.network/) protocol
and of Hysteria Realms (UDP hole punching through a rendezvous server),
packaged as reusable libraries for applications such as remote desktop,
file transfer and port forwarding tools.

The goal is wire compatibility with the official Go implementation
(`apernet/hysteria`, mirrored at `io-nexus/hysteria`) and the official
rendezvous server (`apernet/hysteria-realm-server`).

## Crates

| Crate | What it does |
|---|---|
| `hy2-proto` | Wire formats: QUIC varints, TCPRequest/TCPResponse, UDPMessage and fragmentation, auth headers, Salamander obfuscation. No I/O. |
| `hy-nat` | STUN discovery, Realms punch packets, candidate selection (including symmetric-NAT port prediction), and `MuxSocket`, one UDP socket shared by STUN, punching and QUIC. Independent of Hysteria's proxy protocol. |
| `hy-identity` | Persistent server identity (device ID, TLS certificate, random realm name), per-device credentials with revocation, client pairing records that hold references to a local secret store, and passphrase-sealed invites (Argon2id + ChaCha20-Poly1305). |
| `hy2` | Hysteria 2 client and server on quinn: HTTP/3 authentication, TCP proxy streams, UDP relay over datagrams, certificate pinning, Brutal congestion control. Takes any `quinn::AsyncUdpSocket`. |

| `hy-realm` | Rendezvous HTTP client (register, heartbeat, events, connect), client-side introduction (STUN → connect → punch) and a server runtime that keeps a realm registered across failures and answers punch requests concurrently. |
| `hy-link` | What applications call: `serve()` a device with its persistent identity, `connect()` to a paired device over direct UDP or Realms with parallel route attempts and safe fallback. |
| `hysteria-rs` | CLI built on the libraries (`server init/run/add-device/revoke`, `client import/probe/forward`). |

## Pairing in short

```
# server (once)
HYSTERIA_RS_REALM_TOKEN=... hysteria-rs server init --rendezvous realm://rendezvous.example.com
hysteria-rs server add-device --name laptop --allow 127.0.0.1:5900 --out laptop.invite   # prints a passphrase
hysteria-rs server run

# client (once): deliver laptop.invite and the passphrase through different trusted channels
HYSTERIA_RS_INVITE_PASSPHRASE=... hysteria-rs client import --invite laptop.invite

# afterwards, any time, from any network
hysteria-rs client forward laptop --local 127.0.0.1:5901 --remote 127.0.0.1:5900
```

Secrets are never passed as command-line arguments.

## Bootstrap over SSH

Applications can run `server setup --json` on a trusted, non-PTY SSH exec
channel. Send one `hy_link::bootstrap::Setup` JSON line (v1, under 64 KiB)
including a fresh, random invite passphrase, then read `Ready` and open its
sealed invite. Never log that channel. This authorizes one new device for
`127.0.0.1:<ssh_port>` only. The persistent mode initializes once, or use
`--existing` to require an existing device-mode identity. Neither starts a
daemon: supervise `server run --listen 0.0.0.0:<udp_port> --tcp-only` separately.
`server status --json` returns identity metadata, not a daemon liveness check.
`server add-device --json --passphrase-from-env` emits a non-secret receipt.

On Unix, add `--ssh-signaling` to `server run` to enable hole punching on
the **existing** UDP listener with device authentication. The daemon creates
`server/ssh.sock` (0600) inside its private state directory. No public control
port is added. On a trusted non-PTY SSH exec channel as the same user, run
`server signal --json` with the same `--state-dir`. Use a `bootstrap::Session`
as the channel for `signaling::connect_via` with the paired client device ID.
Each invocation relays one offer and one answer, then can exit. A revoked or
unknown device returns `{"error":"denied"}`; stop without retrying. Never log
the exchange. Both peers need working STUN and compatible UDP paths. Set the
daemon's STUN servers with `--stun`; the client cannot override them.

With `--temporary`, the command instead starts a private ephemeral TCP-only
server (UDP port zero allowed), replies with the actual UDP port, then accepts
`hy_link::signaling` offers on that same channel until EOF. No rendezvous or
persistent pairing is needed. Use `Target::from_invite` to keep client state
in memory and keep the channel open as long as the QUIC connection is needed.

On a host with a restricted management network, `server setup --json --temporary
--listen 192.0.2.10:8443` overrides the requested UDP bind address and port.
Use an address assigned to the host and allow UDP only from the intended peer.
The invitation uses the requested `direct_host` and the actual bound port.
An unavailable address or occupied port fails setup; there is no fallback to a
wildcard address. Without `--listen`, the default remains `0.0.0.0:<udp_port>`.
If a tunnel passes individual UDP datagrams but drops segmentation offload
(GSO) batches, add `--no-gso` to that temporary server only. This can cost
more CPU and does not change the system interface settings. Rust callers
can set `QuicConfig::enable_gso` to `false` (default `true`).

### SSH deployment on resource-limited hosts

`cargo build --locked --profile ssh -p hysteria-rs` produces a size-optimized,
stripped `target/ssh/hysteria-rs` (thin LTO, abort on panic). This is a build
choice, independent of the runtime `--profile`. The executable and v1 setup
protocol are unchanged. For example, over a private SSH exec channel:

```sh
hysteria-rs server setup --json --temporary --profile minimal --gso auto \
  --idle-exit-secs 90 --max-connections 2
```

The same runtime flags work on `server run`, not on persistent pairing.
Probe **each subcommand's** `--help` before adding flags on older binaries;
omit unsupported options only when safe, or upgrade first if a limit is required.
Older temporary servers may support `--no-gso` but not `--gso off`.

| Profile | Tokio workers | Stream / total receive | Send window | Bidirectional streams | Datagram queues (RX / TX) |
|---|---:|---:|---:|---:|---:|
| minimal | 1 | 256 KiB / 1 MiB | 1 MiB | 8 | 64 / 64 KiB |
| light | 2 | 1 MiB / 4 MiB | 4 MiB | 32 | 256 / 256 KiB |
| standard (default) | Tokio default | 8 MiB / 20 MiB | Quinn default | 1024 | 4 / 1 MiB |
| performance | Tokio default | 16 MiB / 64 MiB | 64 MiB | 2048 | 4 / 1 MiB |

Windows and queues are per QUIC connection, not preallocations or hard RSS
limits. Smaller windows may reduce throughput on long paths. Workers exclude
the main thread, SSH stdin reader and blocking operations. Pairing still uses
Argon2id (19 MiB workspace, two passes, one lane) in every profile. As an
initial planning estimate, leave at least 48 MiB available per minimal setup,
plus any tmpfs upload, other processes and extra connection/stream load.
Measure on the target; profiles never relax certificate or device checks.

- `--max-connections N` limits simultaneous QUIC connections, including
  handshakes and draining connections. The pending Initial queue is also
  capped at N. Omit for the previous behavior (no added cap).
- `--idle-exit-secs N` exits after N seconds without an authenticated
  connection, not inactivity on a live SSH session. A new authenticated
  connection resets the timer. The temporary server also bounds the initial
  request wait and starts a fresh timer after Ready. EOF stops it even with
  live clients. Both numeric limits require positive integers; no idle exit
  is enabled by default. `server run` does not depend on stdin.
- GSO remains allowed by default. `--gso on` permits it where supported;
  `--gso off` or `--no-gso` disables it for this server. Do not combine the
  two flags. `--gso auto` conservatively disables batching on CGNAT or
  Tailscale IPv6 listen addresses, OpenWrt, or hosts with a recognized Linux
  tunnel interface (e.g. `tailscale0`, `tun0`, `wg0`). This is a heuristic,
  not a delivery test: an unrelated tunnel can trigger it and a remote tunnel
  may be invisible. No interface settings are changed.
- `--resource-stats` emits a `resources ` line with JSON to stderr at startup
  and every 10 seconds: profile, worker count, open/authenticated counts,
  RSS and peak RSS in KiB and thread count (procfs values are null when
  unavailable). No addresses, IDs or credentials are included in these
  samples. Keep stderr separate from protocol stdout; ordinary logs may still
  include connection metadata. Use `--log off` to suppress tracing.

## Authentication modes

- **Devices (default)**: each client gets its own credential
  (`<device-id>:<secret>`, the official `userpass` format) and its own list
  of reachable targets. `server revoke <id>` refuses its new connections and
  closes its open ones; other devices are not affected.
- **Password**: one shared password, compatible with the official
  `auth.type: password`. Revoking means changing the password for everyone;
  it is not device-level authentication.

## Status

See [docs/INTEROP.md](docs/INTEROP.md) for what has been tested against the
official implementation.

## Building

```
cargo build --release
cargo test
```

TLS uses rustls with the aws-lc-rs provider, because the official client's
Chrome-parroting ClientHello only offers an X25519MLKEM768 key share and a
server without post-quantum key exchange would force a HelloRetryRequest
that the parroting client does not complete.

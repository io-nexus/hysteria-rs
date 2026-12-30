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

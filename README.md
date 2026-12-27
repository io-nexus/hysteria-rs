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

More crates follow as the work in [docs/ROADMAP.md](docs/ROADMAP.md) lands.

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

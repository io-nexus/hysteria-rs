# Interoperability log

Official binaries used: `hysteria` built from `io-nexus/hysteria` commit
`74e551a` (quic-go fork `apernet/quic-go v0.67.1-0.20261224231705`), and
`hysteria-realm-server` built from `apernet/hysteria-realm-server` (main as of
2026-12-27). All tests below ran on one Linux host over loopback unless
stated otherwise; loopback tests do not prove NAT traversal.

## Direct Hysteria 2 (no Realms)

| Client | Server | TCP (1 MiB random, SHA-256 checked) | UDP echo | Notes |
|---|---|---|---|---|
| Rust (`hy2`) | Official Go | pass | pass | password auth, pinned self-signed cert from `hysteria cert` |
| Official Go (default Chrome parroting) | Rust (`hy2`) | pass | pass | needs the aws-lc-rs provider, see README |
| Rust | Rust | pass | pass | `crates/hy2/tests/loopback.rs` |

Known limitation: an official client configured with
`quic.disableChromeParrot: true` omits the `max_datagram_frame_size`
transport parameter. quinn then refuses to send QUIC datagrams to it, so UDP
relay from a Rust server to such a client does not work. TCP is unaffected,
and the default (parroting) official client advertises datagram support.

How to reproduce: `crates/hy2/examples/hy2_probe.rs` (client side) and
`crates/hy2/examples/hy2_serve.rs` (server side), with a TCP/UDP echo
service as target.

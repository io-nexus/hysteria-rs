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

## Realms (hole punching through the official rendezvous)

### Test network

`scripts/netns-lab.sh` builds an emulated network from Linux network
namespaces: a rendezvous host with two STUN responders on a shared
"internet" bridge, and two hosts each behind its own NAT router (iptables
`MASQUERADE`, unsolicited inbound packets dropped, no port forwarding). The
client cannot open any TCP or UDP connection to the server's LAN address or
to its NAT; the scenario `no-tcp-path` checks that before anything else.

This is real NAT traversal through two separate Linux NATs, but it is not a
test across two real ISP networks. Linux conntrack NAT behaves like a
port-restricted cone NAT. Real-world results with other NAT types (carrier
grade NAT, symmetric NAT) are not covered by these runs.

Run: `sudo scripts/netns-lab.sh up && sudo -E HYGO=... RVGO=... scripts/e2e-realms.sh all`.

### Results (2026-12-27)

| Scenario | Result | Evidence |
|---|---|---|
| no-tcp-path | pass | client gets "network unreachable" for the server LAN and a timeout for the server's NAT address |
| Rust client → Rust server | pass | route realms, peer seen as the server NAT's public address `198.51.100.2:<port>`, 4 MiB echoed, SHA-256 equal, ~50 ms to connect |
| Official client → Rust server | pass | official client `tcpForwarding` over realms, 4 MiB SHA-256 equal; Rust server logged the punch from the client NAT `198.51.100.3:<port>` |
| Rust client → official server | pass | official server registered with `listen: realm+http://...`, Rust client punched to `198.51.100.2:<port>`, 4 MiB SHA-256 equal |
| Rust client → Rust server, direct route only | pass | server on a public address, `--route direct`, no rendezvous involved |

Forced-Realms runs (`--route realms`) never fall back to another route; a
success therefore means the hole punch worked. No TCP relay exists in this
code base.

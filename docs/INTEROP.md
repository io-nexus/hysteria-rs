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

## Restarts, network changes and failures (step 3, 2026-12-27)

Same emulated two-NAT lab, `scripts/e2e-realms.sh all`, server heartbeat
set to 3 s to keep the run short (the default follows the rendezvous TTL,
30 s with the official server). Every row is one run; "failed as expected"
rows check that the failure is reported at the right stage.

| Scenario | Result | What was checked |
|---|---|---|
| restart/graceful | pass | SIGTERM, restart, same device ID and certificate, client reconnects with the original pairing, re-registered in 0.3 s |
| restart/after-crash | pass | SIGKILL leaves the session on the rendezvous (409 `realm_taken`); the persisted session ID releases it, re-registered in 0.3 s instead of waiting up to the 60 s TTL |
| netchange/server-public-ip | pass | server NAT changes public IP; detected on the next heartbeat, fresh session published, client connects to the new address |
| netchange/client-public-ip | pass | client NAT changes public IP; client simply rediscovers and connects |
| rendezvous-down | pass | client fails at stage `rendezvous`; server keeps retrying and re-registers on its own when the rendezvous returns |
| udp-blocked/all-udp | pass | fails at stage `stun` |
| udp-blocked/to-peer | pass | STUN works, punch times out: stage `punch` |
| handshake-timeout | pass | punch packets pass but full-size QUIC packets are dropped: stage `quic` |
| fallback/auto-mode | pass | rendezvous down, server also has a public address: auto mode uses the direct route and reports the Realms failure |
| fallback/forced-realms | pass | same setup with `--route realms`: fails, never falls back |
| trust/rotated-cert | pass | server certificate rotated: client refuses (no fallback, no downgrade); a new invite is refused on import without `--allow-cert-change`; after an explicit update it connects |
| same-nat (no hairpin) | pass | two hosts behind one NAT that does not hairpin: works through the host candidate |
| same-nat, public candidates only | expected failure | without host candidates it fails like the official client |
| symmetric NAT on both sides | expected failure | `MASQUERADE --random-fully` on both NATs: punch times out, matching the upstream compatibility table |

A change of network found two problems that are now handled:

1. After the server's public address changes, its old event stream to the
   rendezvous is dead, but the rendezvous cannot tell and keeps handing it
   punch requests. The server now starts a fresh session (deregister and
   register) when its public address changes, and also when a heartbeat is
   not echoed on the event stream.
2. Pooled HTTP connections can be dead after a change; rendezvous requests
   now always use a fresh connection.

Error messages from the rendezvous client no longer contain request URLs,
because the URL path holds the realm name.

## Device authorisation and revocation (step 4, 2026-12-27)

| Scenario | Result | What was checked |
|---|---|---|
| devices/concurrent-A and -B | pass | two client devices behind the same NAT transfer 4 MiB each at the same time through the same server socket; each gets its own bytes back (SHA-256 per client) |
| devices/target-not-allowed | pass | device B asks for a target outside its allow list; the server answers "target not allowed" |
| devices/revoke-cuts-open-connection | pass | revoking device A from another process closes A's open connection within about a second |
| devices/revoked-A-rejected | pass | A's new connections fail with an authentication error (no fallback) |
| devices/B-unaffected | pass | B still connects and transfers after A was revoked |
| devices/wrong-secret | pass | a valid device ID with a wrong secret is rejected |
| devices/official-client-revoked | pass | the official Go client using a revoked device credential gets `authentication error, HTTP status code: 404` |

Device credentials are `<device-id>:<secret>`, the official `userpass`
format, so official clients use them unchanged. In shared-password mode
(`server init --auth password`) every client uses the same secret: there is
no way to revoke one device, and the allow list applies to all clients.

## Existing-connection signaling (step 5, 2026-12-27)

| Scenario | Result | What was checked |
|---|---|---|
| signaling/existing-channel | pass | no rendezvous running; offer and answer exchanged over a toy TCP relay standing in for an application's own channel; punch through both NATs; 4 MiB SHA-256 equal; the channel is still usable afterwards |
| unit: replay, stale, wrong device | pass | `crates/hy-link/tests/signaling.rs` |
| unit: failure keeps the channel, foreign answers ignored | pass | same file |

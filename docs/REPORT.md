# Status report, 2026-12-27

`io-nexus/hysteria-rs` was empty when this work started, so everything here
is new code. The official Go implementation (`io-nexus/hysteria` at
`74e551a`) and the official rendezvous (`apernet/hysteria-realm-server`)
served as references and as interop partners.

## Commits on main

| Commit | Step |
|---|---|
| `e4e75ef` | Protocol core: Hysteria 2 client/server, STUN, Realms punch packets, shared UDP socket |
| `ea79483` | Step 1: persistent identity, device credentials, pairing records, sealed invites |
| `0f5625b` | Step 2: Realms interop and direct connections, CLI, two-NAT lab |
| `f0c1a81` | Step 3: restarts, network changes and failure handling |
| `8abf52f` | Step 4: device authorisation and revocation |
| `550ac6f` | Step 5: hole punching over an existing application channel |

## How to run the tests

```
cargo test                                   # 48 unit and integration tests
cargo build --release
sudo scripts/netns-lab.sh up                 # two NATed hosts in network namespaces
sudo -E HYGO=/path/to/hysteria RVGO=/path/to/hysteria-realm-server scripts/e2e-realms.sh all
```

The last full run passed all 35 end-to-end checks; the output is in
[results/e2e-2026-12-27.txt](results/e2e-2026-12-27.txt).

## Interop matrix

| | Official server | Rust server |
|---|---|---|
| Official client | (upstream) | direct: pass (loopback); Realms: pass (two-NAT lab); Realms + Salamander: pass (loopback) |
| Rust client | direct: pass (loopback); Realms: pass (two-NAT lab) | direct: pass; Realms: pass; existing-channel signaling: pass (two-NAT lab) |

All Realms runs used the official rendezvous server and `--route realms`,
which never falls back to another route.

## Core acceptance run

On the two-NAT lab (`restart` scenario): first connection through Realms,
4 MiB random sample echoed and SHA-256 compared, server stopped and started
again (once gracefully, once with SIGKILL), the client connected with the
original pairing both times and the SHA-256 matched again. Connections took
50 to 75 ms; re-registration took 0.3 s after either restart. The client
reached the server only through the server NAT's public address
(`198.51.100.2:<port>`); the `no-tcp-path` check confirms there was no other
path.

## Not verified

- Two real networks on different ISPs, carrier-grade NAT, real home routers.
  The NATs here are Linux `MASQUERADE` in network namespaces.
- A real US Linux server with a Windows client in China. Nothing was built
  or tested on Windows; the file secret store relies on the user profile's
  ACLs there, not on Unix permissions.
- A rendezvous over HTTPS (`realm://`). The lab used `realm+http://`. The
  HTTPS client uses the WebPKI roots and should work with a properly
  certified rendezvous, but this was not run.
- The public rendezvous `realm.hy2.io` (not contacted, to avoid publishing
  test metadata).
- IPv6 candidates.
- Symmetric NATs with predictable ports (only the random-port case, which
  fails as upstream documents).
- Throughput or fairness of the Brutal congestion controller against the Go
  implementation; only the bandwidth negotiation is implemented as upstream.
- UDP relay from a Rust server to an official client configured with
  `quic.disableChromeParrot: true` does not work (that client omits the
  datagram transport parameter). The default official client is fine.

## Not built in this round

- An OS keychain backend for the secret store (the file backend stores each
  secret in an owner-only file; records only hold references).
- Keeping a verified backup route warm in auto mode. Auto mode races the
  routes and keeps the first that works; the others are dropped.
- Short-lived tickets. Device credentials are long-lived and revocable.
- A QUIC or HTTPS relay for networks where punching cannot work.
- ByteFerry integration and the remote desktop tools themselves (no other
  repository was changed).

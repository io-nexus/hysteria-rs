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

### Password listener on an ARM64 router (2026-12-31, UTC+08:00)

`1cab21a` plus the initial `server compat` changes, **before** BBR changes.
The comparison used the same router, interface, password, strict SNI, TLS
certificate, ordered CIDR rules and destination host. On the LAN an official
client built from `HyNetworks/hysteria` tag `app/v2.14.1` alternated the
official listener and a second port on the same router for seven rounds.
Each side passed seven fresh logins, 70 short TCP checks, 28 UDP echoes
(64, 1200, 1800 and 64 bytes per round) and SHA-256 verification of each
24 MiB transfer. A separate 4096-byte UDP probe failed on both servers.

The WAN checks used the two existing routers' v2.14.1 clients without any
changes. Both servers used the same UDP 443 socket **in sequence**; each
measurement is the median of three sequential 4 MiB transfers per direction
with content checks. Rates are download / upload in decimal Mbit/s.

| Test | Official | Rust candidate | Official after rollback |
|---|---:|---:|---:|
| LAN | 390.83 / 465.47 | 413.39 / 524.97 | — |
| Router A | 13.80 / 32.37 | 1.86 / 17.43 | 13.09 / 41.60 |
| Router B | 18.81 / 39.39 | 16.48 / 38.58 | 17.96 / 37.14 |

The established sessions disconnected on restart. Both clients reconnected
without intervention, but the first health request could fail on either
server. The independent paired Realms service stayed running. The Rust
candidate failed the no-regression requirement and was rolled back. LAN
results do not establish WAN parity or long-term stability.

After changing startup loss handling and the return from ProbeRTT, a private
listener on the same router was tested against the official listener, not
swapped back into production. A user-space UDP test relay added 115 ms per
direction, capped downstream delivery at 24 Mbit/s and discarded every 45th
packet if larger than 700 bytes (counting both directions). After 12 seconds
idle, two consecutive SHA-256-checked 4 MiB downloads per connection gave:

| Download (Mbit/s) | First | Second |
|---|---:|---:|
| Initial Rust candidate (one run) | 3.33 | 9.63 |
| Updated Rust (two alternating runs, median) | 9.74 | 13.99 |
| Official (two alternating runs, median) | 11.24 | 15.76 |

With the relay removed, three alternating LAN rounds gave 441.42 / 551.55
Mbit/s for updated Rust and 400.47 / 487.62 for official. Wrong passwords
and wrong SNI were rejected by updated Rust. The impaired-path gap remains;
these small samples cannot predict the result on either WAN path.

### Shared password and paired listener (development build)

Linux x86_64, Rust 1.99.1, `1cab21a` plus working changes. On an isolated
loopback port, an unmodified official `app/v2.14.1` client (`9e09913`)
used the **same** YAML, CA, SNI, password and TCP/UDP forwarding targets
against the Go listener, then `server run --proxy-config ... --tcp-only
--ssh-signaling`. The server YAML used strict SNI, a loopback /32 allow
rule and a final reject. The Go client verified bidirectional TCP data and
30 UDP echoes (16, 1000, 3500 bytes, ten cycles) against Go. It verified
two more such batches against Rust while paired direct and Realms TCP
sessions were open on that same UDP port. Both device routes transferred
data. STUN and the official rendezvous (`e14921d`) ran locally.

On the final UDP path the same unmodified Go client also served SOCKS5
CONNECT, SOCKS5 UDP ASSOCIATE (15 echoes including 2500-byte payloads) and
HTTP CONNECT against both servers. Only the Go client provided the local
SOCKS5 and HTTP listeners. The Rust server provided HY2 TCP and UDP relay.

`shared_listener_isolates_device_and_proxy` covers certificate selection,
crossed credentials, target restrictions, device-only TCP mode, proxy UDP
and live revocation. `udp_hostname_and_literal_share_a_session_released_on_close`
checks that DNS, IPv4 and mapped IPv4 targets use the same relay port and
QUIC close releases it without waiting for UDP idle expiry. This is not a
production migration or a test of unsupported YAML options.

For a transport comparison a user-space UDP relay added 115 ms per
direction, limited each direction to 24 Mbit/s and dropped every 90th
datagram larger than 700 bytes in each direction. Each run opened a new
connection, idled for 12 seconds and transferred 4 MiB of random data each
way, timing through receipt of the peer's SHA-256. Three alternating runs
per variant, median decimal Mbit/s. Both Rust versions include the shared
listener; the baseline predates the extra Startup window allowance. These
measurements precede the final UDP datagram fast path and use TCP streams.

| Fixed peer and order | Rust baseline | Rust candidate | Official v2.14.1 |
|---|---:|---:|---:|
| Rust baseline server; client upload first | 11.139 | 12.368 | 11.837 |
| Same connection; client download second | 11.113 | 11.130 | 11.020 |
| Official client; server download to client first | 11.090 | 12.361 | 11.352 |
| Same connection; upload to server second | 12.418 | 12.358 | 12.439 |

In the fixed-client series a 32-byte UDP echo also passed after each pair
of transfers. The small upload difference against the official listener
does not establish equivalence. This does not supersede the ARM64 WAN
rollback results above.

For UDP, the Go client used a numeric loopback target, 512 bytes per
datagram with a sequence number and 16 outstanding echoes. Short unpinned
runs were noisy: the first revision measured 56,889 vs 60,386 baseline
echoes/s and subsequent rates varied widely with host load. With separate
two-core CPU affinities for the driver/echo, client and server, five
alternating runs of 32,768 echoes per variant all passed payload checks.
Median round trips/s: baseline 70,614; final Rust 72,373; official 66,438.
Median sampled server thread CPU time per echo was 15.41, 15.87 and 15.84
microseconds respectively. This is not evidence of lower CPU usage, nor
does the small median difference guarantee a speedup on other hardware.

### ARM64 shared listener follow-up (2026-12-31, UTC+08:00)

Same router, `1cab21a` plus working changes, Rust 1.99.1, official v2.14.1
clients. The password listener used the existing YAML and certificate. On
the LAN, five rounds of six 4 MiB transfers each way, with SHA-256 checks,
gave these median download / upload rates in decimal Mbit/s:

| Rust segmentation setting | Official | Rust |
|---|---:|---:|
| Off | 371.80 / 402.19 | 266.75 / 456.56 |
| On | 369.02 / 420.32 | 370.82 / 464.26 |

Only the tested Ethernet listener used `--gso on`; this is not a
recommendation to enable it on tunnel interfaces. For WAN tests the same
two unmodified clients used their existing TUN routes. HTTP GET followed
by PUT, one router at a time, same random payload and SHA-256 verification
in both directions. Only the initial health check allowed retries. A
restart can reset a connection on either server. No router reboot was
tested.

In a first trial, the shared listener used a separate test identity
without rendezvous. The original paired service was still running. Rates
below are medians for 4 MiB transfers, not SSH file transfer rates.

| Router | Official (5) | Rust (5) | Rust (7) | Official (7) |
|---|---:|---:|---:|---:|
| A | 14.305 / 39.743 | 11.282 / 38.498 | 15.220 / 38.607 | 14.454 / 38.973 |
| B | 11.517 / 40.924 | 18.747 / 39.671 | 19.910 / 39.940 | 17.952 / 38.878 |

The next trial moved the existing device identity, authorization and
Realms registration to the shared port. The daemon ran under the original
non-root account with only the low-port bind capability. On this interface
the route's source address differed from the listener alias. Both SSH
signaling and the Realms registration advertised the correct alias after
the `host_candidate` fix. The public STUN address did not change.

On the corrected build, ten new official client connections all received
the target SSH banner and passed TCP and SOCKS5 checks. The 80 UDP echoes
included 1800-byte payloads. An official client on the router used the
existing public Realms registration, established QUIC and completed ten
SOCKS5 reads. This is not a test of two remote NATs. SSH signaling answered
an offer on the existing device's control channel; this check did not
include a remote punching peer. The eShell direct gateway test separately
verified the actual SSH target host key without account login.

16 MiB transfers using that same test procedure, five per direction per
cell. The two Rust builds differ in advertised host candidates, **not**
in congestion control. The second build required a fresh server start.

| Router | Official | Shared Rust | Shared Rust after restart | Official after rollback |
|---|---:|---:|---:|---:|
| A | 18.425 / 34.765 | 18.265 / 31.149 | 6.636 / 31.942 | 19.010 / 32.516 |
| B | 22.082 / 69.869 | 22.381 / 69.763 | 20.527 / 65.365 | 21.359 / 67.913 |

An additional seven transfers on A before that restart gave a median of
19.460 / 33.696. The lower post-restart results do not isolate the cause:
time, client connection state and network conditions also changed. The
official server and independent device listener were restored. On A all
five post-restart Rust downloads (5.066–8.329) were below every download
after rollback (18.653–21.581). The no-regression gate failed despite
successful content checks. Long-term stability and general YAML parity
are not established.

### High-RTT reconnect lab

Run from the repository root with Python 3.11+, OpenSSL and the official
Hysteria binary. Build the previous CLI separately if comparing revisions;
pass its path as another positional argument. `go` selects the official
server. Each round rotates the order. No root privileges, interface changes,
Realms registration or production configuration are needed.

```sh
cargo build --locked --release -p hysteria-rs
mkdir -p temp
HYGO=/path/to/hysteria python3 -I scripts/quic-reconnect.py \
  target/release/hysteria-rs go --rounds 3 --streams 2 --mib 16 \
  --rtt-ms 240 --mbps 24 --queue-ms 40 --drop-every 45 \
  >temp/reconnect.rates 2>temp/reconnect.perf
```

The [driver](../scripts/quic-reconnect.py) uses loopback sockets, a temporary
certificate and password, strict SNI, a loopback-only ACL, and a fresh pair
of processes per trial. The official client verifies the certificate and
opens successive TCP forwards on one QUIC connection. Time from the local
target starting the response to the forwarding client receiving all bytes;
check SHA-256 and EOF for every file. This excludes dialing, handshakes and
hashing. A user-space UDP relay adds half the RTT each way and serializes
downstream traffic only. `--drop-every N` drops every Nth downstream
datagram over 700 bytes after the first request. The queue also drops
arrivals when its backlog exceeds `--queue-ms` (default 100); `drops_total`
and `overflow_total` count these two causes separately per connection.
`downstream_total` counts all server datagrams received by the relay before
either drop decision, including handshake packets and retransmissions. For
each server, use **only the last row of each connection**: divide the sum
of both drop counters by the sum of `downstream_total`. For a subsequent
stream alone, first subtract the previous row's counters. This relay loss
ratio is comparable across implementations, unlike QUIC loss declarations.
`--slow-seconds 5` temporarily limits the first five seconds of the first
response to 6 Mbit/s. `--idle` delays the first request after connection.
The lab enables `hy2::perf=debug` for Rust by default; `--log info` turns
that off. The second stream uses the same sender state as the first.

#### Recovery under repeated loss (2026-12-31)

Debian x86_64, Rust 1.99.1, `1cab21a` plus working changes, official Go
`app/v2.14.1` (`9e09913`) client throughout. Baseline = Rust `server compat`
with the same diagnostics but before the recovery fix. Candidate = updated
Rust CLI. All samples used BBR, not negotiated fixed bandwidth. Three
rotating rounds per profile, two 16 MiB downloads per connection, 240 ms
base RTT, 24 Mbit/s downstream. Profiles ran concurrently on one host;
allow for scheduler noise. Each cell is the median **first / second**
application download in decimal Mbit/s. All 36 fresh connections and 72
content checks passed. The first row used `--log info` and generated no
performance events. No scheduled drops does not exclude queue overflow.

| Downstream profile | Rust baseline | Rust candidate | Official Go |
|---|---:|---:|---:|
| 100 ms queue, no scheduled drops | 19.099 / 21.643 | 19.027 / 21.628 | 19.653 / 21.286 |
| 100 ms queue, drop every 90th | 15.965 / 15.804 | 18.347 / 20.847 | 18.973 / 22.089 |
| 40 ms queue, drop every 45th | 13.425 / 9.358 | 17.679 / 20.262 | 18.519 / 21.647 |
| 100 ms queue, drop every 90th, 6 Mbit/s first 5 s | 8.422 / 14.787 | 11.460 / 20.483 | 8.940 / 20.930 |

The narrow-queue traces isolate a feedback loop. Take `phase=cruise`,
`app_limited=false`, `time_ms >= 3000`. In 157/171 baseline samples the
effective window equaled the recovery limit, versus 2/87 after the fix.
Between seconds 3–6 and 12–15, median baseline `cwnd` fell from 540 to
350 kB, `bbr_Bps` from 23.26 to 14.02 Mbit/s after conversion, and UDP
send rate from 17.62 to 11.37 Mbit/s. Candidate estimates were 24.05 and
24.07 Mbit/s. These interval rates include retransmits and are not the
application rates in the table.

Previously each new recovery could start from a reduced ProbeBw flight.
Frequent losses left too little time to refill the window before old high
delivery samples expired. Recovery now conserves for the initial flight,
then credits ACKs for data sent after recovery began. More losses reduce
the limit and extend recovery without restarting conservation. The model,
pacing limit, ECN response and persistent-congestion reset still apply.

There is a cost: in that profile the median cruise RTT moved from 242.4 to
248.1 ms, and the ratio of summed `lost_packets` to `sent_packets` over all
sampled intervals rose from 3.84% to 5.39%. The candidate's second downloads
ranged from 18.563 to 20.594 Mbit/s, still below Go's 21.010–21.793.
This reproduces one cause of decay, **not** proof of the cause of the
earlier ARM64 restart result or a pass of the WAN no-regression gate.
Neither a production service nor an existing registration was changed.

#### Narrow queue: recovery pacing (2026-12-31)

The **baseline here includes the recovery fix above**. Its first flight of
replacement data no longer stuck at a reduced window, but later ACKs could
open another full flight while the bandwidth probe and a burst of ACKs
each added more room. At 24 Mbit/s and 240 ms the path holds about 720 kB
and a 40 ms queue holds another 120 kB. A 25% upward probe alone exceeds
that queue. These figures describe the lab, not hard-coded link settings.

The new controller can leave Startup early when repeated loss and an RTT
increase coincide after the bandwidth estimate has grown. During ProbeBw
recovery, replacement ACKs refill one bandwidth-delay product (BDP) at full
speed, then earn one extra byte per eight acknowledged. The upward probe
and ACK aggregation share a budget of one eighth of the BDP, with a floor
for scheduler granularity. The down phase removes the burst allowance and
targets one BDP instead of holding the sender below capacity for a round.
The normal gain cycle returns when recovery ends. This changes neither the
wire protocol nor the negotiated fixed-rate controller.

To repeat with two local release builds and one official binary, use the
same `HYGO` for both invocations and keep the trials serial:

```sh
export HYGO=/path/to/hysteria
mkdir -p temp
set -- --rounds 3 --streams 2 --mib 16 --rtt-ms 240 --mbps 24 --queue-ms 40 --drop-every 45
python3 -I scripts/quic-reconnect.py ./baseline ./drain go "$@" >temp/drain.rates 2>temp/drain.perf
python3 -I scripts/quic-reconnect.py go ./drain ./baseline "$@" --log info >temp/quiet.rates 2>temp/quiet.perf
```

Debian x86_64, Rust 1.99.1, `1cab21a` with local changes, official Go
`app/v2.14.1` client throughout. SHA-256 prefixes of the binaries: baseline
`4a1405fad62c`, revised `77a6fce9c7eb`, Go `d0185517b529`. The six rounds
covered all six server orders. The first three enabled Rust performance
events; the last three emitted none. Each build completed 6/6 fresh
connections and 12/12 SHA-256 and EOF checks. Rates below are medians in
Mbit/s; loss includes the scheduled drops and queue overflow.

| Server | First | Second | Second range | Relay loss | Queue drops / downstream datagrams |
|---|---:|---:|---:|---:|---:|
| Rust baseline | 17.71 | 19.50 | 18.16–20.35 | 4.54% | 3,444 / 148,111 |
| Rust revised | 18.62 | 21.65 | 21.10–21.82 | 3.02% | 1,177 / 145,794 |
| Official Go | 18.59 | 21.66 | 21.19–21.69 | 5.99% | 6,074 / 157,945 |

In the instrumented runs the maximum sampled UDP send rate per Rust
connection fell from 38.26–42.52 to 26.58–26.79 Mbit/s. In non-app-limited
ProbeBw down samples the median window rose from 536 to 717 kB while the
median RTT fell from 275.7 to 260.1 ms. The revised second streams had **no
queue drops** but still lost 1,603 of 72,247 datagrams to scheduled drops.
The first streams still experienced queue overflow. With diagnostics off,
second-stream medians were 18.876, 21.644 and 21.683 Mbit/s respectively.

The revised medians are within 0.2% of Go on this profile. The second
stream's range narrowed versus the Rust baseline but was wider than Go's.
This short download experiment tests process restarts, not long-term
uptime, live migration, SSH performance or WAN parity on ARM64. No router,
production service or Realms registration was changed for this comparison.

### ARM64 WAN reconnect comparison (2026-12-31, UTC+08:00)

The router ran the revised `1cab21a` working tree (Rust 1.99.1, release
`aarch64-unknown-linux-musl`, binary SHA-256 prefix `d126caf3141c`)
and official v2.14.1 side by side on **temporary** UDP ports 36472 and
36473. Rust used `server run --proxy-config`, the standard profile,
`--gso on` and `hy2::perf=debug`. Both listeners used the same temporary
certificate, strict SNI, password and single-host ACL. A private instance
of the official rendezvous (`e14921d`) handled setup only. Each successful
client logged the expected public UDP peer. This tests a punched QUIC
path, not the existing 443 port forward or performance over SSH.

Two routers used stock ARM64 v2.14.1 clients with temporary `tcpForwarding`
configs. One site at a time, four paired rounds, reversing order each
round and starting with opposite servers at the two sites. Each trial
started a fresh client, checked the forwarding listener and LAN health
endpoint, then downloaded and uploaded the same random 16 MiB over one
QUIC connection. Both directions required matching SHA-256. Rates are
payload bits divided by `curl` total request time, excluding client startup
and the health check. The servers stayed up between client restarts within
each series. A preflight on B had a Go handshake timeout; a separate local
listener bind failure after login was not a QUIC failure. Neither was a
timed transfer. Later trials used a new loopback port per client process.

**First series.** All 16 fresh connections and 32 content checks passed.
Medians in Mbit/s; per-client download ranges in parentheses.

| Router | Go download | Rust download | Go upload | Rust upload |
|---|---:|---:|---:|---:|
| A | 16.48 (15.93–16.92) | 5.35 (4.06–9.42) | 23.92 | 25.33 |
| B | 19.28 (18.61–19.35) | 18.83 (18.63–19.09) | 2.94 | 2.93 |

On A, 354/363 Rust samples were in recovery and 192/363 had `cwnd` equal
to `recovery_limit`. On B the counts were 31/79 and 4/79. Filter: samples
from 3 s onward with `app_limited=false` and `tx_Bps >= 80000`. The four
mean RTTs on A ranged from 225 to 275 ms. Rust declared lost bytes equal
to 5.28–12.37% of UDP bytes sent per session across both directions on A.
This is **not** a measured network drop rate or comparable to a Go loss
counter. Neither WAN path was artificially shaped.

#### Sustained loss with little RTT growth

To isolate one mechanism, change the [reconnect lab](#high-rtt-reconnect-lab)
to `--rtt-ms 240 --mbps 24 --queue-ms 40 --drop-every 8 --mib 8 --rounds 2
--streams 1`. In the first baseline run, median cruise RTT was 242.2 ms at
3–6 s and 242.5 ms at 30–33 s. Over the same intervals the window fell
from 92.4 to 29.4 kB and estimated delivery from 2.77 to 0.96 Mbit/s. No
queue overflow occurred in either baseline run. This is a controlled
stress test, not a reconstruction of A's packet loss pattern.

Losing one packet in eight requires replacing one per seven delivered.
Above a BDP the old recovery allowance was only one per eight delivered.
After two consecutive non-app-limited recovery rounds with at least two
MTUs lost and losses of at least 1/16 of delivered bytes, the controller
can use the regular 25% probe instead of 12.5%. It reverts to the smaller
allowance if smoothed RTT exceeds the minimum by more than the greater of
4 ms and 1/32 of the minimum. Startup can now continue through repeated
loss events while delivery grows without that RTT increase. A loss of a
quarter flight still stops it. The controller still accounts for each
loss, honors ECN and resets on persistent congestion.

With the same official client, the two baseline downloads were 1.00 and
1.26 Mbit/s. Changing recovery alone gave 5.39 and 5.59. Adding the
startup change gave 12.36 and 12.36 versus 13.39 and 13.34 for Go in
alternating order. These intermediate builds informed the fix; the final
build also clears the consecutive-loss count on recovery exit and a new
ECN response. The library and eShell's embedded controller each passed
14 BBR unit tests.

For the final x86_64 build (`8995188cebe7`), use the same RTT, rate and
queue with **two 16 MiB downloads per connection**. Four alternating
rounds at `--drop-every 8` used sender diagnostics. Three rotating rounds
at `--drop-every 45 --log info` also included the previous Rust build
(`77a6fce9c7eb`). All 17 fresh connections and 34 content checks passed.
Medians in Mbit/s; loss here counts actual downstream drops at the relay.

| Drop every | Build | First | Second | Relay loss | Queue drops / datagrams |
|---|---|---:|---:|---:|---:|
| 8 | Final Rust | 15.79 | 17.52 | 13.04% | 624 / 108,574 |
| 8 | Official Go | 16.17 | 18.71 | 14.11% | 2,344 / 115,243 |
| 45 | Previous Rust | 18.59 | 21.68 | 3.06% | 613 / 72,916 |
| 45 | Final Rust | 18.57 | 20.92 | 2.95% | 534 / 72,841 |
| 45 | Official Go | 18.68 | 21.67 | 6.00% | 3,053 / 78,989 |

The severe decay did not recur, but the second-stream median remained
below Go in both profiles. Fewer queue drops do not establish parity.

#### ARM64 follow-up on the same ports

Only the temporary Rust server was replaced (SHA-256 prefix `35b5ba2d360e`).
The official reference stayed up. The follow-up reversed the starting
order at both sites and used a separate loopback port per client launch.
GSO, the test identity, rendezvous, ACL and file content did not change.

All 16 fresh connections and 32 SHA-256 checks passed again. Medians in
Mbit/s; download ranges in parentheses. Each cell covers four transfers.

| Router | Go download | Rust download | Go upload | Rust upload |
|---|---:|---:|---:|---:|
| A | 17.07 (16.47–17.19) | 16.86 (15.33–18.25) | 24.73 | 25.67 |
| B | 18.82 (18.49–19.22) | 19.27 (16.36–19.39) | 2.93 | 2.93 |

The Rust download median on A rose from 5.35 to 16.86 Mbit/s, 1.2% below
the paired Go median. Rust downloads varied more than Go's at both sites.
These short runs do not establish throughput parity or long-term stability.

On A the recovery limit matched the window in **0/88** active samples,
versus 192/363 previously, although 75/88 still indicated recovery. The
aggregate Rust ratio of declared lost bytes to UDP bytes sent increased
from 10.37% to 12.68%, and the range of session mean RTTs rose to
306–331 ms. The new throughput does not show that packet loss or queueing
improved. Client launch to local listener readiness, observed at 1 s
intervals, took about 2 s in two Rust trials and 6–7 s in the other two;
all four Go trials took about 2 s. This includes rendezvous and is not
a measurement of QUIC handshake latency alone.

**Readiness diagnosis.** The original Rust trials took 7.05, 6.04,
2.02 and 2.03 s to be observed ready on A. First sampled RTTs were 240,
229, 236 and 237 ms. [The sender watcher](../crates/hy2/src/server.rs)
starts only **after** successful authentication. These samples cannot
attribute an earlier delay to a particular packet or phase. An earlier
trial with the same Go client also took 6.04 s against Go.

In a separate health-only reproduction on A, enable `--log-level debug
--log-format json` on the stock client and subtract its millisecond event
timestamps. Measure STUN discovery, connect request/response, punch,
socket handoff to login and client mode to TCP listener. Do not retain
the raw debug output. The following pair overlapped site B's transfer
series; no bulk traffic was generated by these probes.

| Server | STUN | Rendezvous | Punch | QUIC + login | Total to listener | Observed by script |
|---|---:|---:|---:|---:|---:|---:|
| Rust | 4,001 | 697 | 109 | 514 | 5,323 | 6,050 |
| Go | 4,002 | 700 | 198 | 511 | 5,414 | 6,050 |

After B finished, four more health-only launches on A reproduced the
delay against **both** servers with no concurrent bulk test. All times
below are milliseconds, in launch order, with the default STUN deadline.

| Server | STUN | QUIC + login | Total to listener | Observed by script |
|---|---:|---:|---:|---:|
| Rust | 242 | 475 | 1,487 | 2,020 |
| Go | 253 | 472 | 1,523 | 2,020 |
| Go | 4,003 | 504 | 5,073 | 6,050 |
| Rust | 4,004 | 489 | 5,200 | 6,050 |

The 1 s polling interval added up to 977 ms to the observed time in
these runs. With only the test client's `realm.stunTimeout` set to 1 s,
the same order gave STUN times of 230, 1,001, 246 and 237 ms and listener
times of 1,302, 2,565, 1,554 and 1,212 ms. This was not a direct-connect
test, and the original 7.05 s launch lacks a phase trace to explain the
extra second.

The Go client's `extras/realm/stun.go` (`app/v2.14.1`, `Discover`)
waits for all outstanding transactions or the discovery deadline before
returning partial results. This precedes contacting either listener.
With three loopback STUN responders the phase took <1 ms; silencing one
gave 4,002 ms, then 1,000 ms with a 1 s test-only `realm.stunTimeout`.
This explains the reproduced four-second delay, not necessarily every
slow launch in the original series. Shortening the deadline may discard
the only reachable mapping on a slow network. The temporary servers and
client fixtures were removed. The original UDP 443 and 8443 processes
remained running with unchanged service scripts and firewall configuration.

### Replacement traffic on consecutive downloads (2026-12-31)

This is a **loopback** follow-up to [the sustained loss test](#sustained-loss-with-little-rtt-growth),
not another router deployment. The previous final x86_64 Rust binary
(`8995188cebe7`) is now the baseline. In its four high-loss traces, the
median send rate dropped from 23.37 Mbit/s in cruise to 19.65 Mbit/s in
probe-down. The median probe-down window was 633 kB, almost exactly one
BDP at the measured delivery rate. Filter: non-app-limited samples at
least 3 s after authentication. These are UDP interval rates including
retransmissions, not file throughput.

The [controller](../crates/hy2/src/bbr.rs) estimates BDP from **delivered**
bytes but Quinn's window limits **all** outstanding bytes. The candidate
refills both the delivered flight and a bounded allowance for replacements
before reducing ACK credit. Its pacing window uses the same allowance,
including during probe-down. For each of two consecutive rounds, divide
lost bytes by delivered bytes; use the smaller ratio, capped at 25%.
App-limited rounds, fewer than two MTUs lost, zero delivery or rising RTT
do not earn credit. The allowance shares the existing probe cap with ACK
bursts. It does not increase the bandwidth estimate. Recovery exit, ECN
response and persistent congestion discard the history.

A second interruption occurred when the minimum RTT expired during the
next download despite an empty flight between requests. Before expiry,
a packet sent after the flight emptied can refresh the **timestamp**, not
raise the minimum, if at least 200 ms elapsed from drain to ACK and the
sample is within the smaller of 4 ms and 1/32 of the minimum. A late ACK
of an older packet does not qualify. Continuous flows still probe.

For two 16 MiB streams per connection use the [reconnect driver](#high-rtt-reconnect-lab)
on Debian x86_64. Rust 1.99.1 release, `1cab21a` plus working changes,
candidate `ea6f6dddf01c`, official v2.14.1 (`d0185517b529`) as client
throughout and as the Go reference. Run each command separately, with
`HYGO` set to the official binary. The relay drops every Nth large
datagram **before** serialization, so dropped packets do not consume the
simulated link budget. Do not extrapolate to loss after a WAN bottleneck.

```sh
set -- --rounds 3 --streams 2 --mib 16 --rtt-ms 240 --mbps 24 --queue-ms 40
python3 -I scripts/quic-reconnect.py ./before ./after go "$@" --drop-every 8
python3 -I scripts/quic-reconnect.py go ./after ./before "$@" --drop-every 8 --log info
python3 -I scripts/quic-reconnect.py ./after go ./before "$@" --drop-every 45 --log info
```

All **27/27** fresh client/server pairs connected and **54/54** downloads
passed SHA-256 and EOF checks. The high-loss runs covered all six server
orders, the moderate runs three rotations. First and second are median
payload Mbit/s. Relay loss includes both scheduled and queue drops, summed
over both streams; queue counts are shown separately.

| Drop every | Server | First | Second | Second range | Relay loss | Queue drops / downstream datagrams |
|---|---|---:|---:|---:|---:|---:|
| 8 | Rust before | 15.82 | 17.02 | 15.54–17.70 | 12.89% | 689 / 162,557 |
| 8 | Rust after | 16.64 | 19.09 | 18.03–19.51 | 12.88% | 682 / 162,573 |
| 8 | Official Go | 16.42 | 18.54 | 17.37–18.76 | 14.19% | 3,622 / 173,254 |
| 45 | Rust before | 18.63 | 21.64 | 21.02–21.66 | 2.97% | 546 / 72,854 |
| 45 | Rust after | 18.72 | 21.86 | 21.14–21.97 | 2.83% | 443 / 72,751 |
| 45 | Official Go | 18.65 | 21.65 | 21.64–21.71 | 6.03% | 3,076 / 79,019 |

At one drop in eight the second download was faster than the baseline in
6/6 rounds and faster than Go in 5/6. The median increased 12.2% versus
the baseline; total relay loss was effectively unchanged. No server had
second-stream queue drops in this profile. With diagnostics off, second
medians were 17.54, 19.04 and 18.56 Mbit/s respectively.

In the three instrumented rounds the median cruise delivery estimate rose
from 20.83 to 23.98 Mbit/s. Probe-down window and UDP send rate rose from
632 to 725 kB and 19.24 to 21.83 Mbit/s. Median probe-down RTT also rose
from 256.4 to 260.1 ms. Four baseline samples and no candidate samples
showed the four-packet RTT probe; sampling every 250 ms cannot count every
transition. Under moderate loss, Go's second downloads varied less. This
short experiment does not establish long-term stability, WAN performance
or production readiness. Neither production listener was touched.

### ARM64 retest with replacement credit (2026-12-31, UTC+08:00)

Rebuilt `1cab21a` plus the recovery and RTT changes above for
`aarch64-unknown-linux-musl` (release, SHA-256 prefix `ae89df81d2dc`).
The local and deployed hashes matched. Repeated the paired WAN test on
temporary UDP 36472 (Rust, GSO on, sender diagnostics) and 36473 (official
v2.14.1). Each stock v2.14.1 client process used a fresh loopback port,
private rendezvous, the expected public QUIC peer and a health check.
One connection carried one 16 MiB download and one 16 MiB upload through
TCP forwarding. No reconnect was allowed within a transfer pair. Payload
Mbit/s = 134.217728 / request seconds, excluding setup. Differences are
Rust minus Go, computed before rounding. Minimum and median compare each
column's own statistic, not the minimum or median of the paired differences.

#### Router A

19:38:33–19:41:32. All 8 fresh connections and 16 SHA-256 checks passed.
Go ran first in odd rounds, Rust first in even rounds. No outliers removed.

| Round | Rust down | Go down | Difference | Rust up | Go up | Difference |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 17.152 | 15.839 | +1.313 | 26.650 | 23.856 | +2.794 |
| 2 | 16.943 | 15.524 | +1.419 | 24.270 | 23.664 | +0.606 |
| 3 | 7.999 | 4.074 | +3.925 | 24.743 | 22.104 | +2.639 |
| 4 | 15.613 | 14.674 | +0.939 | 20.128 | 22.514 | −2.386 |
| Median | 16.278 | 15.099 | +1.179 | 24.507 | 23.089 | +1.418 |
| Minimum | 7.999 | 4.074 | +3.925 | 20.128 | 22.104 | −1.976 |

Rust led in 4/4 downloads and 3/4 uploads. Median differences were +7.8%
and +6.1%, but Rust's lowest upload (round 4) was 8.9% below Go's lowest
(round 3). The two slowest downloads both occurred in round 3: Go took
32.946 s and Rust 16.779 s. Both completed without a restart.

For the slow Rust download, 54/55 active samples showed recovery but
**0/55** had `cwnd == recovery_limit`. As above, use non-app-limited
samples at least 3 s after authentication with `tx_Bps >= 80000`.
In the 3–6 and 6–9 s intervals the mean window was 212 and 203 kB and
UDP send rate was 6.69 and 6.32 Mbit/s. At 12–15 s these rose to 408 kB
and 12.58 Mbit/s; the last partial interval from 15 s reached 618 kB and
19.07 Mbit/s. Mean RTT in those intervals stayed between 252 and 254 ms.
These sender rates include retransmissions. The data show slow growth,
not a progressive window collapse. They do not identify a shared cause:
the trials ran sequentially, and Go had no equivalent sender trace.

#### Router B

19:41:43–19:49:50. All 8 fresh connections and 16 SHA-256 checks passed.
Rust ran first in odd rounds, Go first in even rounds. Same file and
listeners as A. Neither site ran bulk transfers during the other's test.

| Round | Rust down | Go down | Difference | Rust up | Go up | Difference |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 13.232 | 18.129 | −4.897 | 2.918 | 2.933 | −0.015 |
| 2 | 14.648 | 18.420 | −3.772 | 2.924 | 2.926 | −0.002 |
| 3 | 14.293 | 18.941 | −4.648 | 2.919 | 2.977 | −0.058 |
| 4 | 3.332 | 18.230 | −14.898 | 2.969 | 2.951 | +0.018 |
| Median | 13.763 | 18.325 | −4.562 | 2.922 | 2.942 | −0.021 |
| Minimum | 3.332 | 18.129 | −14.797 | 2.918 | 2.926 | −0.008 |

Rust's medians were 24.9% lower downstream and 0.7% lower upstream.
The fourth download took 40.286 s versus 7.362 s. Even in rounds 1–3,
Rust was 20.5–27.0% slower downstream, so the gap was not just one outlier.

In round 4, 133/136 active Rust samples indicated recovery and 66/136
had `cwnd == recovery_limit`, compared with 42/87 and 18/87 in rounds
1–3 combined. Mean RTT was 352 ms versus 254–296 ms in rounds 1–3.
From the 3–6 s to the 12–15 s interval, mean window fell from 350 to
113 kB and UDP send rate from 7.89 to 2.57 Mbit/s. By 36–39 s these
had recovered to 272 kB and 6.10 Mbit/s. The whole-session ratio of
declared lost bytes to UDP bytes sent was 17.27% versus 0.78–1.90% in
rounds 1–3. This is a sender observation, not a wire loss measurement.
It does not explain the gap in every round or isolate the effect of the
controller from network conditions.

**Replacement criterion not met.** The 16/16 fresh connections and
32/32 content checks across A and B exclude four health-only preflights.
They do not establish long-term stability, UDP forwarding performance or
performance on the production path. Both temporary listeners and all
test credentials were removed. The original UDP 443 and 8443 processes,
listeners, startup scripts and firewall configuration were unchanged.

### Isolated follow-up: changing RTT during a download

`scripts/quic-reconnect.py` ran three rotations per profile with a fresh
official client, one 16 MiB download per connection, 240 ms initial RTT,
24 Mbit/s and a 40 ms queue. SHA-256 executable prefixes: prior Rust
`ea6f6dddf01c`, revised Rust `db14bcc6849c`, official `app/v2.14.1`
`d0185517b529` (also the client). All 36 downloads passed SHA-256 and EOF
checks. Below: median Mbit/s and aggregate downstream relay drop percentage
(scheduled drops plus queue overflow, not sender loss estimates).

| Profile | Prior Rust | Revised Rust | Official |
|---|---:|---:|---:|
| Drop every 80th packet, +16 ms at bulk start | 9.613 / 1.240% | 17.551 / 2.988% | 18.343 / 6.619% |
| Drop every 80th, then every 6th and +112 ms after 1.5 s | 7.207 / 15.924% | 12.542 / 16.025% | 14.373 / 17.968% |
| Fixed RTT, drop every 45th | 18.723 / 3.608% | 18.772 / 4.302% | 18.719 / 8.735% |
| Fixed RTT, drop every 8th | 16.444 / 13.209% | 16.429 / 13.082% | 16.451 / 16.181% |

The revised controller tolerates sparse startup loss only while delivery
grows and RTT remains low and non-increasing. Persistent recovery with
inflated RTT and falling delivery can trigger an early drain to measure a
fresh minimum instead of treating queued RTT as the new path delay. The
two changing-RTT medians improved by 82.6% and 74.0%, but were still 4.3%
and 12.7% below the official server. Queue drops increased in some profiles.
This synthetic test neither reproduces a specific WAN event nor validates
router performance, uploads or long-term stability. No production change.

### Refilling after an early RTT recheck

In the slowest +112 ms trial above (10.571 Mbit/s), the sender had a
704,304-byte window at 3.767 s. Draining to measure the new RTT reduced it
to 5,808 bytes. At 4.269 s only 1,452 bytes remained in flight at the last
ACK, yet the four-packet limit still applied. At 4.772 s the sender had
left ProbeRTT but the recovery limit was now just 2,904 bytes. At 5.023 s
the UDP send rate was 2.64 Mbit/s. These are sampled sender observations,
not a capture of individual loss events.

The [controller](../crates/hy2/src/bbr.rs) still drains first. For an
**early delay recheck only**, it then resumes sending while waiting for a
new RTT sample. The refill is capped by the old bandwidth-delay product,
the pre-drain flight, the model window and the current recovery limit,
subject to the four-packet minimum. A delayed ACK from before the drain
cannot finish the recheck. The sender resumes at neutral gain without
carrying forward pre-drain ACK burst credit. Periodic probes keep the
four-packet limit throughout the hold. The fixed-rate mode is unchanged.

#### Six-order reconnect comparison

Linux x86_64, Rust 1.99.1, `1cab21a` plus working changes. Run the
[loopback lab](../scripts/quic-reconnect.py) sequentially with the same
official `app/v2.14.1` client, `--rounds 3 --streams 1 --mib 16 --rtt-ms 240
--mbps 24 --queue-ms 40`. For each profile, rotate all three servers, then
reverse their starting order and repeat with `--log info` instead of Rust
sender diagnostics. Each server occupied each position twice. Both profiles
drop only downstream datagrams larger than 700 bytes on schedule:

- **Step**: `--drop-every 80 --step-after 1.5 --rtt-step-ms 112 --step-drop-every 6`.
- **Sustained**: `--drop-every 6`, no RTT change.

The first comparison used the refill change alone (`123725ff2709`). All
36 new connections passed SHA-256 and EOF checks. Step medians were 10.612,
13.012 and 14.411 Mbit/s for baseline, refill and Go respectively. Under
sustained loss, medians were 15.309, 15.706 and 15.549, but the minima were
**7.849, 7.933 and 3.161**. Neither slow Rust transfer overflowed the queue.
Between ~1.25 and 1.5 s the bandwidth estimates still grew 24.6% and 19.1%,
yet both had left Startup by 1.76 s. The slow refill trace's only sampled
ProbeRTT was at 17.325 s, already application-limited.

An isolated regression test reproduced the premature exit: eight loss
events during a round with 20% growth and no queue. This falls short of
Startup's 25% growth threshold. The final build tolerates the event count
alone on the first such round if growth still exceeds 12.5% and RTT does
not indicate a queue. It does not reset the stalled-round counter, grant
extra startup gain or ignore loss of a quarter flight.

The **second comparison** below used a fresh baseline and official run,
not the first set of controls. Each row represents six fresh connections.
Rates are application Mbit/s; relay loss is scheduled drops plus overflow
divided by all downstream datagrams. No slow samples were excluded.

| Profile | Server (SHA-256 prefix) | Median | Min–max | Relay loss | Queue drops / datagrams |
|---|---|---:|---:|---:|---:|
| Step | Baseline `db14bcc6849c` | 12.529 | 10.096–13.399 | 16.220% | 870 / 84,752 |
| Step | Final `f5fd56254bb6` | 13.238 | 12.068–13.823 | 16.192% | 847 / 84,809 |
| Step | Go `d0185517b529` | 14.407 | 14.217–14.757 | 17.932% | 2,859 / 91,347 |
| Sustained | Baseline `db14bcc6849c` | 15.685 | 15.059–15.854 | 18.104% | 1,298 / 86,593 |
| Sustained | Final `f5fd56254bb6` | 15.618 | 14.921–15.857 | 18.079% | 1,274 / 86,554 |
| Sustained | Go `d0185517b529` | 15.334 | 3.073–15.617 | 19.292% | 2,886 / 92,335 |

All 36 new connections and downloads passed again. In the three traced
step runs the final build refilled to 669–684 kB before leaving ProbeRTT;
`bbr_min_rtt_us` rose from about 241 to 353 ms after unit conversion while
Quinn's `min_rtt_us` stayed near 241 ms. The step median rose 5.65% versus
baseline and the minimum rose 19.53%, but Go was faster in every step run.
The final sustained median was 0.43% below baseline and 1.85% above Go.
Neither Rust version repeated its slow outlier in this set; the traced
final runs grew by more than 25% at 1.5 s. The new guard is exercised by
the unit test, not proven to prevent every real slow start. These are short
synthetic downloads, not evidence of sustained WAN parity, uploads or ARM64
performance. No production listener or registration was changed.

### ARM64 WAN retest after RTT refill (2026-12-31, UTC+08:00)

Cross-built the final controller above for `aarch64-unknown-linux-musl`
from `1cab21a` plus working changes (Rust 1.99.1, release, static). The
deployed SHA-256 prefix matched `7ec2552f7b8e`. The reference server and
both official clients matched `01dc94b66fbe` (v2.14.1). Rust used UDP 36472
with GSO and sender diagnostics, Go used UDP 36473. Both used a private
rendezvous, test-only credentials, the same certificate and a single LAN
test host. Only signaling used the management network. Each client checked
the public QUIC peer and port and fetched a health response before timing
the two 16 MiB transfers over TCP forwarding. The download had to match the
expected SHA-256 and the upload had to match the target's original content.
The same connection had to carry both transfers without reconnecting.

Four pairs per site, alternating the starting server. The sites ran
sequentially. Rates below are decimal Mbit/s (134.217728 divided by request
seconds), including request latency but excluding client setup. Readiness
is client launch to local listener, including rendezvous, not QUIC handshake
time. Medians and minima are per column; all trials are included.

#### Router A: refill build

21:53:38–21:57:24. Go first in odd pairs. All 8 fresh connections and
16 content checks passed. Median readiness was 5.81 s for Rust (1.68–7.56)
and 5.85 s for Go (2.04–5.94). No phase trace attributes the 7.56 s delay.

| Pair | Rust down | Go down | Rust up | Go up |
|---|---:|---:|---:|---:|
| 1 | 10.350 | 15.192 | 24.138 | 22.919 |
| 2 | 12.121 | 16.188 | 25.067 | 23.419 |
| 3 | 15.987 | 2.432 | 23.322 | 12.432 |
| 4 | 15.175 | 13.642 | 23.354 | 25.066 |
| Median | 13.648 | 14.417 | 23.746 | 23.169 |
| Minimum | 10.350 | 2.432 | 23.322 | 12.432 |

The Rust download median was 5.3% lower, the upload median 2.5% higher.
Go's third download took 55.182 s and the upload 10.796 s. Lower tail
rates in that pair do not establish a persistent problem with either server.

#### Router B: refill build

21:57:46–22:06:21. Rust first in odd pairs. All 8 fresh connections and
16 content checks passed. Median readiness was 1.79 s for Rust (1.69–5.38)
and 1.70 s for Go (1.60–3.31).

| Pair | Rust down | Go down | Rust up | Go up |
|---|---:|---:|---:|---:|
| 1 | 8.308 | 17.552 | 2.940 | 2.938 |
| 2 | 9.026 | 17.801 | 3.019 | 2.922 |
| 3 | 12.156 | 18.212 | 2.913 | 2.925 |
| 4 | 8.953 | 3.270 | 2.910 | 2.910 |
| Median | 8.990 | 17.677 | 2.926 | 2.923 |
| Minimum | 8.308 | 3.270 | 2.910 | 2.910 |

The Rust download median was **49.1% lower**, the upload median 0.1%
higher. Go's 41.050 s fourth download is included. Rust was slower in all
three other downloads. The Rust sender was already in Drain 2.009–2.512 s
after authentication in each trial, with estimated bandwidth of only
3.2–5.7 Mbit/s. Median UDP send rate was 6.802 Mbit/s at 3–6 s and 9.904
at 6–9 s (active intervals only). At or after 3 s, 114/187 active samples
were in recovery and 68/187 hit the recovery limit. Active samples here
exclude app-limited intervals and `tx_Bps < 80000`. None showed a positive
`delayed_rounds` value. The sampled four-packet probes in pairs 1 and 2 did
not appear until 15.823 and 11.552 s. Early slow growth therefore deserves
investigation separately from the later probes. The data do not isolate
why Startup ended or distinguish endpoint effects from WAN variation.

**Replacement criterion not met.** Across A and B, 16/16 new connections
and 32/32 SHA-256 checks passed. Both clients and the two temporary server
instances were removed. The original UDP 443 and 8443 processes, listeners,
startup states, binaries, init scripts and firewall configuration matched
the pre-test checks. No production switch or restart was performed.

### Startup with a small RTT offset and moderate loss

The first sampled Drain in each of router B's four runs above looked as
follows. Times are relative to authentication. Excess is smoothed RTT minus
the controller's RTT floor. Lost packets are **per sampling interval**
(about 250 ms), not the number of loss callbacks in a BBR round.

| Pair | Time (s) | BBR estimate (Mbit/s) | Floor (ms) | Excess (ms) | Lost packets |
|---|---:|---:|---:|---:|---:|
| 1 | 2.009 | 3.20 | 242.9 | 10.7 | 6 |
| 2 | 2.512 | 5.04 | 244.6 | 13.1 | 9 |
| 3 | 2.511 | 5.67 | 250.8 | 11.4 | 3 |
| 4 | 2.512 | 3.78 | 289.1 | 13.2 | 9 |

At 3–9 s, 17, 21, 11 and 14 of 24 active samples per pair still exceeded
the queue threshold (1/32 of the floor on these paths). The ratio of
declared lost bytes to UDP bytes sent in those intervals was 5.42%, 4.60%,
2.68% and 4.94%. The samples cannot identify the exact loss callback or
distinguish propagation delay from actual queue growth on the WAN.

On loopback, adding 12 ms at the start of a download and dropping every
22nd large downstream datagram reproduced early Drain with **zero** queue
overflow. The old sender was in Drain at 1.758 s at 4.22 Mbit/s. It could
stop probing after two loss events once the measured bandwidth-delay
product reached two initial windows and losses exceeded 2% of the flight,
even if delivery was still growing rapidly.

The [controller](../crates/hy2/src/bbr.rs) extends the 2% allowance to 1/16
of a flight under a small offset only when the last round was not
application-limited and its **raw** delivery rate reached 125% of the
previous nonzero growth reference. A filtered peak alone does not qualify.
The offset must stay within 1/8 of the floor. The first revision also
required that the rise since the previous round not exceed the queue
threshold. This worked for a stable offset but not for a step during
Startup.

The final revision allows one small step across that threshold only if
the preceding growth round was below the queue threshold and **already**
lost at least two MTUs but no more than 1/8 of delivered bytes. The new
offset must be at most 1/16 of the floor. A further rise from a queued
round cannot use that exception. Neither change inflates the bandwidth
estimate or modifies steady-state recovery, ECN, persistent congestion or
fixed-rate mode. Before their respective fixes, both regression tests
`startup_probes_through_moderate_loss_only_on_measured_growth` and
`startup_allows_one_small_delay_step_only_if_loss_predates_it` failed with
`Drain` instead of `Startup`.

#### Isolated reconnect comparison

Linux x86_64, Rust 1.99.1, `1cab21a` plus working changes. Run the
[loopback lab](../scripts/quic-reconnect.py) with `--rounds 3 --streams 1
--mib 16 --mbps 24` and a fresh official `app/v2.14.1` client for each
download. Rotate three servers, one at a time. For Start and Step, also
reverse the initial order and rotate with `--log info` instead of sender
diagnostics, covering all six orders. Time the transfer, not client setup.
Scheduled drops apply only to downstream datagrams larger than 700 bytes.

- **Start:** `--rtt-ms 240 --queue-ms 40 --drop-every 22 --rtt-step-ms 12`.
- **Step:** `--rtt-ms 290 --queue-ms 40 --drop-every 25 --step-after 0.8 --rtt-step-ms 12`.
- **Narrow:** `--rtt-ms 240 --queue-ms 12`, no scheduled drops.
- **Heavy:** `--rtt-ms 240 --queue-ms 40 --drop-every 6`.

The first comparison used six rotations for Start and three for each
other profile. All 45 new connections passed SHA-256 and EOF checks.
Median Mbit/s (baseline / first revision `0109a841053f` / Go): Start
8.1265 / 16.802 / 17.609, Step 7.963 / **7.673** / 16.680, Narrow
17.654 / 18.181 / 19.379, Heavy 15.820 / 15.842 / 2.793. All three
Step traces of the first revision had left Startup by 2.008 s at only
3.54–3.74 Mbit/s without queue overflow. This motivated the second change.

The **final comparison** used fresh controls. All 54 new connections
(18 per server) passed SHA-256 and EOF checks. Each Start and Step row
has six trials; each other row has three. No slow transfers were removed.
Units are application Mbit/s. Relay loss is the sum of scheduled drops and
queue overflow divided by all downstream datagrams, not sender estimates.

| Profile | Server (SHA-256 prefix) | Median | Min–max | Relay loss | Queue drops / datagrams |
|---|---|---:|---|---:|---:|
| Start | Baseline `f5fd56254bb6` | 8.184 | 8.148–8.346 | 4.534% | 0 / 74,100 |
| Start | Final `103f6348de29` | 16.779 | 16.708–16.876 | 6.010% | 1,112 / 75,279 |
| Start | Go `d0185517b529` | 17.7345 | 17.333–17.833 | 10.266% | 4,875 / 83,275 |
| Step | Baseline | 7.902 | 7.572–8.037 | 3.990% | 0 / 73,676 |
| Step | Final | 16.236 | 16.150–16.653 | 5.748% | 1,323 / 75,083 |
| Step | Go | 16.940 | 16.734–17.101 | 12.075% | 6,972 / 85,071 |
| Narrow | Baseline | 18.580 | 18.482–18.863 | 5.624% | 2,108 / 37,482 |
| Narrow | Final | 19.018 | 18.731–19.178 | 5.424% | 2,027 / 37,374 |
| Narrow | Go | 18.947 | 18.931–19.485 | 10.123% | 4,200 / 41,488 |
| Heavy | Baseline | 15.730 | 14.982–15.902 | 18.194% | 688 / 43,333 |
| Heavy | Final | 15.665 | 10.602–15.800 | 17.678% | 462 / 43,064 |
| Heavy | Go | 15.174 | 3.274–15.543 | 18.644% | 1,161 / 46,283 |

In the three traced Start rotations, the first sampled Drain moved from
1.76 s at 3.98–4.24 Mbit/s to 2.51 s at 18.06–18.29 Mbit/s. For Step it
moved from 2.01 s at 3.47–3.70 to 3.01–3.02 s at 23.53–23.65 Mbit/s.
Median throughput improved 105.0% and 105.5% respectively, at the cost of
more queue drops. Go was still faster by comparison: the final medians
were 5.4% and 4.2% below Go. Narrow showed no median regression here.

Heavy remained variable. In the 10.602 Mbit/s transfer, the first sampled
Drain was at 2.009 s, estimated bandwidth 6.07 Mbit/s and excess RTT only
1.5 ms, with no relay overflow. A baseline transfer in the first comparison
also drained at 2.009 s at 6.06 Mbit/s with only 1.9 ms excess. This is
not the moderate-loss RTT-offset case. Three runs cannot establish tail
stability. These tests do not validate uploads, ARM64 or WAN performance.
Neither production listener nor any registration was modified.

#### ARM64 shared-listener check under emulation

Cross-built the final source above (`1cab21a462c9` plus local changes,
Rust 1.99.1, Zig 0.17.0, release, `aarch64-unknown-linux-musl`). The
15,363,528-byte ELF has no dynamic dependencies. SHA-256:
`a0674dfd1270a7a5ec7611f8d99322d82b23cf6b9a02b819988e0628d5e9ab75`.

QEMU user mode 7.2.22 ran the ARM64 binary as an unprivileged user on
Linux x86_64. One ephemeral loopback UDP port served both the paired
device and password/TLS proxy. The official rendezvous server
(`e14921d4902b`), STUN responder, OpenSSH target and clients were local.

- Three fresh OpenSSH connections via the native Rust CLI, forced **direct,
  Realms, direct**, each verified the SSH host key and a 512 KiB echo.
  The server disabled host candidates. BBR Startup samples were observed.
- Three fresh official v2.14.1 clients verified the proxy certificate and
  simultaneously transferred 16 MiB each way over TCP per connection.
  Both byte counts and SHA-256 digests matched before shutdown and EOF.
  Each client also exchanged 64-, 1,024- and 3,000-byte UDP payloads.
- A separate initial attempt half-closed the upload before the download
  completed. It read only 1,653,298 of 16,777,216 download bytes. The
  official client's `app/internal/forwarding/tcp.go` returns after either
  copy loop finishes and closes both connections. The successful trials
  used explicit lengths in both directions before closing; they do **not**
  establish early half-close support in that client.

The test released the listener and deleted temporary identities. No public
Realms registration, router deployment, WAN retest or Windows UI run was
performed. Emulated loopback results establish functionality, not router
throughput or stability.

#### Heavy loss: early Drain after a rebound

This is an offline analysis of the Heavy runs above, **not** a new
throughput comparison. The 10.602 Mbit/s transfer passed SHA-256. At
1.758 s its effective window was 260,166 bytes. At 2.009 s it was in
Drain with a 51,821-byte window, well below the 393,359-byte recovery
limit. At the equivalent sample the 15.800 and 15.665 Mbit/s transfers
were still in Startup, with bandwidth estimates of 8.225 and 7.676 Mbit/s.

From 3 to 8 s, all 20 samples of the slow transfer were in recovery,
but none reached the recovery limit. In 18 samples the effective window
was within 0.01% of the pacing cap of 1.25 times the bandwidth-delay
product. Raising the recovery limit would not address that earlier exit.

The slow transfer and the earlier 11.206 Mbit/s baseline shared a pattern:
the filtered estimate grew by 19.9% and 24.7%, respectively, then nearly
doubled, then grew by at most 1.2% before the first sampled Drain. The
roughly 250 ms snapshots do not expose raw delivery rounds or individual
loss callbacks. A synthetic 240 ms round sequence reproduces a possible
cause: after the rebound, eight loss events during the first nearly flat
round select Drain just before a further increase in delivery.

The follow-up change, **not in the binaries above**, waits one more
round before exiting on event count alone. It requires consecutive
high-loss rounds without queue growth or application limits, partial
growth above 12.5% but below 25%, a rebound of at least two compounded
25% steps, then raw delivery still at least 87.5% of the peak. It does
not reset the flat-round counter, add gain or change recovery pacing.
`cargo test --offline --locked -p hy2 --lib startup_high_loss_rebound`
checks both the extra measurement and the congestion guards. The first
case returned Drain instead of Startup before the change. Both tests
passed afterwards in the standalone and embedded libraries.

#### Rebound experiment: sustained loss and a one-RTT loss pulse

Linux x86_64, Rust 1.99.1 release, `1cab21a` plus local changes. Two
isolated builds used identical sources except for the BBR revision and
diagnostics. Before / after `bbr.rs` SHA-256 prefixes were `e02810cd8c5d`
and `8076565f026f`; measured binaries `c5f26a2707be` and `cb4f01be42d5`.
The unmodified `app/v2.14.1` binary `d0185517b529` was both the reference
server and the client in every trial.

The [loopback lab](../scripts/quic-reconnect.py) ran one fresh connection
at a time, one 16 MiB download, 240 ms RTT, 24 Mbit/s and a 40 ms queue.
Each profile used the three rotations of Before / After / Go, then the
three rotations of Go / After / Before. No results were trimmed. The
relay counted downstream datagrams larger than 700 bytes from the start
of the download. With one-based index `n`, the fixed schedule dropped
`(n + 4) % 6 == 0` (2, 8, 14, ...). A separate 1 MiB calibration had
elicited the target sequence at this offset; short trials are excluded.
Since Before did not hit the target in the fixed set, a separate pulse
set changed the divisor to 5 only from 480 ms inclusive to 720 ms
exclusive after download start. The counter was not reset. Each row
contains six trials. All 36 downloads passed SHA-256 and EOF checks.

Rust logged raw delivery rounds, eighth loss callbacks and Drain entries
in temporary copies only. Go used its built-in `HYSTERIA_BBR_DEBUG=1` on
the server only. Exit is the time from **download start** to the first
Drain message, measured by the driver's monotonic clock, including pipe
and scheduling delay. This is not the earlier 250 ms sampling clock
relative to connection setup. Loss is (scheduled drops + queue drops) /
all downstream datagrams, pooled per row. Rates are application Mbit/s.

| Profile | Server | Minimum | Median | Exit seconds, median (range) | Loss | Queue drops / datagrams |
|---|---|---:|---:|---:|---:|---:|
| Fixed | Before | 14.909 | 15.4115 | 2.035 (2.015–2.047) | 18.225% | 1,400 / 86,717 |
| Fixed | After | 14.499 | 15.5215 | 2.004 (1.970–2.046) | 17.561% | 816 / 85,991 |
| Fixed | Go | 3.121 | 9.2675 | 1.605 (0.730–2.505) | 17.981% | 1,684 / 90,840 |
| Pulse | Before | 10.797 | 15.6280 | 2.022 (1.511–2.052) | 17.754% | 967 / 86,202 |
| Pulse | After | 14.344 | 14.9735 | 2.031 (1.982–2.172) | 17.387% | 650 / 86,164 |
| Pulse | Go | 15.075 | 15.2490 | 2.484 (2.467–2.503) | 19.638% | 3,208 / 92,979 |

Fixed: median +0.71%, minimum **−2.75%** versus Before. Go had three
early exits around 0.73 s (3.121–3.313 Mbit/s) and three at 2.48–2.51 s
(15.222–15.460). Its median falls between these groups. The target
sequence occurred twice after the fix but never before it in this set,
so the minimum difference is not a matched estimate of the fix's effect.

At the two matching eighth callbacks, the revised sender stayed in
Startup at 1.505 and 1.508 s. Raw delivery went from 5.842 → 5.835 →
10.330 and 5.767 → 5.860 → 10.230 Mbit/s. Both exited on a later plateau
near 10.7–10.8 Mbit/s, when the tenth loss callback exceeded 2% of flight
without a queue. Neither transfer overflowed the relay queue.

Pulse: the minimum rose **32.85%**, but the median fell **4.19%** versus
Before and was 1.81% below Go. The slow Before transfer delivered 2.485 →
3.024 → 5.780 → 5.754 Mbit/s. At 1.511 s the eighth callback reported
loss equal to 3.03% of flight with no queue. It exited immediately. The
two corresponding After transfers stayed in Startup for another 475–479 ms
and reached 9.464 and 10.096 Mbit/s in the very next round. Their final
application rates were 14.462 and 14.344 Mbit/s. A separate, higher
plateau at 13.802 Mbit/s had sparse loss at callback eight and later
exited on queue growth. It is not counted as an eighth-callback match.

Across both profiles, replaying the three raw rounds leading into each
of the five matching callbacks and the cumulative flight/loss state through
both revisions selected Drain five times before and Startup five times
after. This pairs the **decision**, not the throughput. The four matching
live After transfers all exited at the next plateau, without queue growth,
on callback ten at 2.05–2.18% loss relative to flight. Their UDP transmit
rates (including retries) over sender samples from 3 to 8 s were
23.09–24.01 Mbit/s versus 13.94 in the slow Before run. The protection
addresses this early exit but the second plateau remains. Six trials per
row and uneven trigger counts do not establish non-regression or predict
router or WAN performance. No deployment or public endpoint was involved.

#### Second plateau: bounded Startup decision replay

The four After traces above (Fixed A1/B1, Pulse A1/B2) still gained
4.55–5.65% in raw delivery at the second plateau. At round close, the
pre-ACK flight was 1.66–1.71 times the sum of delivered and lost bytes.
There was no queue signal. At loss callback eight all four flights were
still below the existing 2% threshold; by callback ten they had crossed it.

The follow-up controller (`bbr.rs` SHA-256 prefix `1a45e9cc56cd`) allows
one final measurement only after the first confirmation round reports at
least eight loss events and another rebound of two compounded 25% steps.
The next raw delivery sample must grow by more than 1/32 and at most 1/8
over the peak. The flight must cover at least 125% of delivered plus lost
bytes. The same high-loss, no-queue, non-application-limited checks apply.
The allowance expires at the next round and cannot rearm in that Startup.
It neither resets the flat-round count nor adds gain or changes recovery.

`cargo test --offline --locked -p hy2 --lib startup_second_plateau` runs
three focused tests in each workspace. The normalized 240 ms fixtures
selected Drain in all four cases before the change and Startup in all four
afterwards. All three tests passed in both libraries, including no further
growth, insufficient flight, queue onset, a quarter-flight loss, ECN and
persistent congestion. Separately, replaying the saved five-round inputs
and cumulative callback-ten state with the original and revised methods
gave the same four decision changes. This does not reconstruct intervening
ACKs or measure subsequent throughput. **The 36 downloads above predate
this change.**

#### Second plateau: live Startup comparison

In this new set, Before **includes** the first rebound fix (`8076565f026f`);
After adds the last confirmation (`1a45e9cc56cd`). The measured Linux
x86_64 release builds were `9e85c4c2d2b0` and `d9c541dfb872` (Rust 1.99.1,
`1cab21a` plus local changes). Both temporary copies logged the same round
fields, callback eight, subsequent crossings of the 2% threshold and Drain.
Official `app/v2.14.1` (`d0185517b529`) was the client throughout and the
Go reference server. As above, the first Drain message is timed from bulk
start, not connection setup. Loss includes scheduled drops and overflows,
divided by all downstream datagrams in that row.

Each profile used all six orders, one fresh 16 MiB transfer per server
per order, over loopback with 240 ms RTT, 24 Mbit/s and a 40 ms queue.
Fixed lost every sixth large downstream datagram starting with number 2.
Pulse used the same counter but dropped `(n + 4) % 4 == 0` instead during
480–720 ms (end exclusive), **not** the earlier divisor of five. Rates are
application Mbit/s. No trials from the earlier experiments are included.

Two targeted profiles separate the effect of a real bottleneck from that
of scheduled loss. Both use Pulse with a one-RTT reduction in scheduled
loss (divisor eight during 1,460–1,700 ms) to encourage a small second
rise. Guard additionally cuts the downstream rate to 8 Mbit/s during
1,800–2,040 ms so that queue feedback can interrupt the last confirmation.
Control keeps 24 Mbit/s throughout. The schedules use elapsed download
time only, independent of server identity, phases or measured throughput.
The trigger counts in these profiles do not estimate WAN frequency.

| Profile | Server | Minimum | Median | Exit seconds, median (range) | Loss | Queue drops / datagrams |
|---|---|---:|---:|---:|---:|---:|
| Fixed | Before | 14.112 | 15.7765 | 2.013 (1.984–2.027) | 17.915% | 1,126 / 86,375 |
| Fixed | After | 15.604 | 15.7965 | 2.037 (2.031–2.067) | 18.378% | 1,538 / 86,886 |
| Fixed | Go | 15.049 | 15.3760 | 2.502 (2.491–2.508) | 19.737% | 3,273 / 93,642 |
| Pulse | Before | 7.478 | 14.7485 | 1.991 (1.063–2.027) | 17.172% | 438 / 85,598 |
| Pulse | After | 14.012 | 14.8885 | 2.025 (1.984–2.474) | 17.432% | 661 / 85,878 |
| Pulse | Go | 3.123 | 15.1220 | 2.485 (0.733–2.500) | 18.982% | 2,559 / 92,243 |
| Guard | Before | 7.913 | 12.5875 | 2.019 (1.048–2.061) | 19.021% | 2,146 / 87,541 |
| Guard | After | 10.946 | 14.5090 | 2.059 (2.047–2.075) | 20.222% | 3,264 / 88,870 |
| Guard | Go | 3.063 | 13.6335 | 2.223 (0.733–2.232) | 18.358% | 2,077 / 91,288 |
| Control | Before | 7.675 | 14.6630 | 1.989 (1.048–2.159) | 16.840% | 237 / 85,343 |
| Control | After | 14.965 | 15.2930 | 2.321 (2.041–2.515) | 17.691% | 972 / 86,147 |
| Control | Go | 14.788 | 15.2195 | 2.480 (2.479–2.505) | 19.426% | 3,085 / 93,456 |

All 72 downloads passed SHA-256 and EOF checks (18 per profile). A1–A3
are left rotations of Before / After / Go, B1–B3 of Go / After / Before,
starting with the stated order in each block.

To identify a match, we applied the new eligibility rules to the raw
rounds from both Rust builds, then checked the actual loss callback.
Reaching the plateau alone does not count: without the allowance, that
callback must have selected Drain. In Fixed this happened once Before (B1)
(10.432 Mbit/s estimate, callback ten, 2.09% of flight, no queue) and
never After. The 10.57% higher minimum and 0.13% higher median in Fixed
therefore cannot be attributed to use of the extra round. Loss rose by
0.46 percentage points. Five Before and all six After transfers exited on
the queue guard.

Pulse: the After median was 0.95% above Before and 1.54% below Go. Both
outliers are included. Go exited at 0.733 s in the 3.123 Mbit/s trial.
Before exited at 1.063 s in the 7.478 Mbit/s trial: raw delivery grew by
12.34%, below the **first** partial-growth threshold of 12.5%. It left
Startup on callback eight without a queue, well before the new decision.
The higher After minimum does not demonstrate a fix for that slow path.

Only one Pulse transfer per Rust revision matched. Before (A1) exited on
callback ten at 1.987 s with a 10.381 Mbit/s estimate (14.716 Mbit/s
application rate). After (A2) continued on callback ten at 1.984 s. The
relay had 1.35 ms of backlog and zero overflows. Raw delivery rose from
10.320 to 17.266 Mbit/s at 2.190 s (+67.3%), consuming the allowance.
Normal growth then allowed another round, reaching 18.972 Mbit/s. The
transfer averaged 15.265 Mbit/s, 3.73% above the matching Before trial,
but these are independent connections, not a paired speedup estimate.

There was a cost: when After entered Drain at 2.474 s its smoothed RTT
was only 5.33 ms above the minimum, below the queue threshold. The relay
already held 38.98 ms of data and had dropped 144 packets to overflow.
The sender stopped on loss, not on queue feedback. In three other After
transfers, the second rise was only 1.04–3.06%, below the 3.125% cutoff.
Those exited without the allowance, including the 14.012 Mbit/s minimum.

In Guard, all six After trials exited on the queue guard, one during the
last confirmation (A1). At callback ten the sender saw only 2.031 ms of
extra RTT, while the relay already had a 40.109 ms backlog and 160 queue
drops. The sender aborted the confirmation 87.48 ms later, **before** the
next delivery round, at 8.984 ms excess RTT and 6.04% of flight lost.
Queue drops had reached 207. This shows that feedback can interrupt the
allowance, not that it prevents overflow. A1 averaged 10.946 Mbit/s, below
the 11.216 median of the two matching Before trials (A1/B1). The overall
After loss exceeded Before by 1.20 percentage points and Go by 1.86.

In Control, both After matches (A1/B1) completed the confirmation. The next
raw samples rose from 10.604 to 17.055 and 10.782 to 17.139 Mbit/s. The
allowance was spent in both cases. Application medians for matches were
15.332 Mbit/s After versus 14.345 Before (A1/A3/B2), with 308 versus zero
queue drops. These small, unpaired subsets show the tradeoff; they do not
establish a general speedup or loss non-regression. No public network or
router service was used.

##### Pulse B3: early exit before the first rebound

Offline comparison of the fourth bulk round in all 12 Rust Pulse traces
found one exit at the following eighth loss callback. Seven others used
the partial-growth confirmation and four grew by at least 25%. All 12
had no sender queue signal or application limit at round close. Three
examples below use the same clock relative to download start. Loss here
is cumulative lost bytes / flight **at callback eight**, not relay loss.

| Trial | Reference → sample (B/s) | Growth | Callback loss | RTT excess | Next action | Application Mbit/s |
|---|---:|---:|---:|---:|---|---:|
| Before B3 | 319,513 → 358,934 | 12.3378% | 5.7554% | 1.674 ms | Drain at 1.063 s | 7.478 |
| Before A1 | 303,170 → 357,616 | 17.9589% | 5.7461% | 2.018 ms | Continue to 5.662 Mbit/s | 14.716 |
| After A3 | 304,272 → 344,955 | 13.3706% | 6.0186% | 1.673 ms | Continue to 5.314 Mbit/s | 14.012 |

B3 actually delivered slightly faster than A1 in that round, but started
from a higher reference. At 0.975 s the strict integer comparison needed
`319513 + floor(319513 / 8) + 1 = 359453` B/s. The sample missed by 519 B/s.
The sender counted one flat round, with no confirmation. At 1.063 s it
had lost 11,616 of 201,828 bytes (above 2%, below 25%); the relay had no
backlog or overflow. Neither queue feedback nor a severely depleted flight
caused the exit. The later second-plateau change leaves this branch intact.
Two more Before trials exited on the same branch before either targeted
profile diverged from Pulse: Guard A3 at 1.048 s (3.40% growth, 7.913
Mbit/s) and Control B3 at 1.048 s (6.53% growth, 7.675 Mbit/s). They were
not near the threshold, so a minor rounding change would not cover them.

By 1.273 s the B3 bandwidth estimate had risen to 5.686 Mbit/s, but the
sender was already in ProbeBW rather than Startup. From 3 to 8 s after
bulk start, all 20 samples were in recovery, none application-limited or
at the recovery or model window limit. In 17 the effective window was
within 0.01% of the pacing cap of 1.25 bandwidth-delay products. Median
estimated bandwidth / UDP transmit rate (including retries) were
6.719 / 8.060 Mbit/s versus 20.133 / 24.055 for A1, at median RTTs of
242.54 and 242.36 ms. Raising the recovery limit alone would not address
the observed constraint. This comparison does not establish that lowering
the threshold is safe, or predict the rate B3 would have reached otherwise.

##### First plateau: bounded confirmation replay

The follow-up (`bbr.rs` SHA-256 prefix `416cb9fa641e`, embedded copy
`befe88be6d2d`) keeps the general 12.5% rule. Only the first plateau in
Startup can qualify for a smaller rise. The preceding sample must reach
two compounded 25% growth steps. Both rounds must be unqueued, outside
recovery, not application-limited and have at least eight loss events and
at least the greater of two MTUs or 1/16 of delivered bytes lost. The
new raw sample must rise by more than 1/32 over the peak, and pre-ACK
flight must cover 150% of delivered plus lost bytes. The exception lasts
one measurement, without changing gain or the flat-round count. Real
growth may resume normal probing but cannot rearm this exception.

`cargo test --offline --locked -p hy2 --lib startup_first_rise` runs four
new tests. The three normalized slow traces selected Drain before the
change and Startup afterwards. Both libraries passed all four tests,
including expiry, rebound, insufficient flight, a queue, quarter-flight
loss, ECN and persistent congestion. A separate offline replay using the
logged rates, byte counts and flights changed the eighth-callback decision
for Pulse B3, Guard A3 and Control B3, leaving the other 11 Rust Pulse
decisions unchanged. Guard A1 still continued at callbacks eight and ten
and drained at 29 with 8.984 ms excess RTT. These are sampled decisions,
not a reconstruction of every ACK. **All 72 downloads above predate this
change; no new throughput or loss result is claimed.**

#### First plateau: live confirmation and queue feedback

This is a new set of 36 fresh loopback connections. Before now includes
the second-plateau fix (`bbr.rs` SHA-256 prefix `1a45e9cc56cd`); After
adds first-plateau confirmation (`416cb9fa641e`). Linux x86_64 release,
Rust 1.99.1, `1cab21a` plus local changes. The measured Rust binaries were
`d9c541dfb872` and `550be61181fa`. The first was reused, not its results.
Removing the same four logging blocks from the isolated sources recovered
the stated hashes. Other build inputs matched. Official `app/v2.14.1`
(`d0185517b529`) was both the Go reference and the client throughout.

The [loopback driver](../scripts/quic-reconnect.py) used 240 ms RTT,
24 Mbit/s, a 40 ms queue and one 16 MiB download per connection. Each
profile used all six serial orders (A1–A3 and B1–B3 as above). **All 36
passed SHA-256 and EOF checks.** To target the first plateau rather than
the second, these schedules differ from the preceding experiments:

- Pulse: for downstream datagrams larger than 700 bytes, number from one
  at bulk start. Drop `(n + 4) % 6 == 0`, except during 480–720 ms when
  `(n + 4) % 10` in `{0, 3, 6}` is dropped. Do not reset the counter.
- Guard: same loss schedule, but cut the downstream rate to 4 Mbit/s
  during 840–1,080 ms. Both time windows exclude their upper bound.
  Neither schedule depends on the sender or its logs.

Rates are application Mbit/s. Exit is the driver's monotonic time from
bulk start to the first Drain message, including pipe scheduling, not
handshake time. Loss pools scheduled drops plus overflows over all
downstream datagrams. Six transfers per row; no outliers removed.

| Profile | Server | Minimum | Median | Exit seconds, median (range) | Loss | Queue drops / datagrams |
|---|---|---:|---:|---:|---:|---:|
| Pulse | Before | 7.430 | 14.3480 | 1.985 (1.030–2.475) | 17.000% | 263 / 85,424 |
| Pulse | After | 13.857 | 14.5415 | 1.996 (1.989–2.485) | 17.039% | 298 / 85,461 |
| Pulse | Go | 2.758 | 9.1015 | 1.596 (0.731–2.483) | 17.767% | 1,415 / 90,344 |
| Guard | Before | 6.440 | 6.6020 | 1.121 (1.046–1.136) | 16.897% | 167 / 85,265 |
| Guard | After | 6.410 | 6.8380 | 1.124 (1.115–1.136) | 16.863% | 138 / 85,235 |
| Guard | Go | 2.766 | 2.8135 | 0.732 (0.730–2.760) | 16.943% | 562 / 89,212 |

**Pulse.** After improved the minimum by 86.50% and the median by 1.35%
versus Before, with 0.039 percentage points more loss. At the first
plateau, two Before transfers (A2/B3) met the new criteria but drained on
callback eight at 1.030/1.046 s, finishing at 7.430/7.489 Mbit/s. After
used the new exception once (A1): 6.09% raw growth, 6.00% of flight lost,
no relay backlog or overflow at callback eight (1.050 s). Raw delivery
rose from 2.758 to 5.759 Mbit/s at 1.225 s. That consumed the allowance;
the later rebound checks were existing behavior. A1 averaged 14.984
Mbit/s, with 139 overflow drops by Drain. This is not a paired speedup.

**Guard.** After improved the median by 3.57% and reduced loss by 0.034
percentage points, but its minimum fell by 0.030 Mbit/s (0.47%). One
Before match (B1) drained on callback eight at 1.046 s. Both After matches
(A2/B2) continued at callback eight, when the sender still saw less than
2.4 ms excess RTT despite 12/13 relay overflows. The sender canceled both
confirmations before another delivery sample, 87.40/72.45 ms later, at
callbacks 14/13 with excess RTT of 12.485/8.575 ms. Loss was 10.34/10.22%
of flight, below the 25% severe-loss threshold. In both, `queued=true`
blocked confirmation even though `early=false`: the bandwidth-delay
product was below the separate early-drain threshold. Feedback did not
prevent the initial overflows (15/14 by Drain).

Go exited near 0.73 s in three Pulse trials and five Guard trials, before
the capacity cut could take effect. The other three Pulse trials achieved
15.192–15.292 Mbit/s; the Pulse median lies between the two clusters.
The small samples establish that the new path ran and could be interrupted,
not sustained superiority, non-regression or expected router performance.

### ARM64 WAN: Router A as the server (2027-01-01, UTC+08:00)

This reverses the roles in the [refill comparison](#arm64-wan-retest-after-rtt-refill-2026-12-31-utc0800).
The earlier Router A was a **client** (Rust vs Go: −5.3% down, +2.5% up).
The −49.1% download gap belonged to **Router B**, not retested here. Do not
pool those samples with this run or interpret the difference as a measured
before/after improvement on one path.

Router A ran the workspace `1cab21a` plus local changes (Rust 1.99.1,
static ARM64 musl release `9fb57d7c9488`, controller `416cb9fa641e`, GSO on,
UDP 36472) and stock v2.14.1 (`01dc94b66fbe`, UDP 36473). Each pair had
fresh credentials, certificate, private rendezvous, processes and a loopback
HTTP fixture restricted to a single test IP by both forwarding policies.
Automatic port mapping was disabled. Only coordination used the management
network; each client verified TLS and checked that its QUIC peer was public.
The NAT may assign a different public port from the configured listener.

The same Linux x86_64 client (`app/v2.14.1`, `9e09913`, Go 1.26.11,
`8005e42f94f5`) was used against both. A build overlay added numeric event
logging to a preallocated memory mapping without changing control decisions.
It recorded sends, ACK and loss batches, RTT, bytes in flight, BBR mode,
bandwidth, window, pacing rate and recovery. This **client** trace measures
the upload sender. For downloads, `hy2::perf` sampled Rust at about 250 ms;
stock Go's `HYSTERIA_BBR_DEBUG` reported phase transitions and occasional
bandwidth/pacing data, not a complete per-packet server trace.

Each new connection carried a health check, a 16 MiB download and a 16 MiB
upload with SHA-256 checks in both directions. Rates in decimal Mbit/s are
134.217728 divided by each request's elapsed seconds (including request
latency, excluding connection setup and health check). Go went first in odd
pairs, Rust in even pairs. A separate health-only preflight had no timed data.

| Pair | Rust down | Go down | Rust up | Go up | Faster down / up |
|---|---:|---:|---:|---:|---|
| 1 | 24.319 | 25.364 | 18.518 | 17.731 | Go / Rust |
| 2 | 16.905 | 19.532 | 18.601 | 17.166 | Go / Rust |
| 3 | 25.714 | 24.714 | 16.689 | 16.697 | Rust / Go |
| 4 | 26.533 | 24.036 | 16.885 | 16.809 | Rust / Rust |
| 5 | 24.680 | 24.613 | 18.106 | 16.796 | Rust / Rust |
| 6 | 18.199 | 26.123 | 16.539 | 18.958 | Go / Go |
| Median | 24.499 | 24.663 | 17.495 | 16.988 | |
| Minimum | 16.905 | 19.532 | 16.539 | 16.697 | |

**Throughput criterion met on this path.** All six pairs are included.
Downloads were within the specified 5% tolerance (−0.664%, three wins each);
uploads were +2.988% (four Rust wins and two Go wins). All 12 fresh
connections completed without reconnecting and all 24 hashes matched.
Both Rust minima were lower. Median readiness, not part of the throughput
criterion, was 3.923 s for Rust versus 1.796 s for Go. Six pairs do not
establish long-term reliability or parity on the earlier Router B path.

In pair 2, the client sent a 333-byte packet 460 ms after its first BBR
send. It was not acknowledged before the next same-size sends at 2,964 ms.
Rust sampled no outgoing bytes from 1,004 through 3,014 ms after auth, with
zero post-ACK flight and `app_limited=true`. In pair 6 there were also zero
outgoing bytes at 4,267–5,774 ms. These gaps are retained, not attributed
to a BBR limit. No further tuning or third build was needed for this run.

The six pairs ran from 10:58:31 to 11:03:00 (+0800). The two temporary UDP
listeners, target, credentials and private state were removed after each
pair. The original processes and start times, binary, init scripts, startup
links, firewall configuration and input rules matched at the end. Router A
had no UDP 443 or 8443 listener before or after. No other router was accessed.

### ARM64 WAN: Router B client to Router A server (2027-01-01, UTC+08:00)

Router B was the stock v2.14.1 client, as in the [earlier four pairs](#router-b-refill-build).
This preserves the direction, **not the path**: the remote server changed to
Router A. The two server binaries, ports, private rendezvous and restricted
fixture were as in the preceding test. Each fresh client checked the public
peer, WAN interface, certificate and health response. Rust went first in
odd pairs. Each rate includes one 16 MiB HTTP request, excluding setup,
in decimal Mbit/s from Router B's perspective. No trials were discarded.

| Pair | Rust down | Go down | Rust up | Go up |
|---|---:|---:|---:|---:|
| 1 | 37.382 | 33.225 | 3.029 | 2.970 |
| 2 | 37.137 | 35.085 | 2.983 | 3.009 |
| 3 | 36.326 | 35.405 | 2.980 | 3.032 |
| 4 | 34.541 | 35.612 | 3.015 | 3.027 |
| 5 | 34.456 | 36.090 | 3.025 | 3.023 |
| 6 | 34.967 | 35.688 | 2.995 | 3.010 |
| Median | 35.646 | 35.508 | 3.005 | 3.017 |
| Minimum | 34.456 | 33.225 | 2.980 | 2.970 |

12:51–13:04: all 12 connections stayed up through both requests, all
24 SHA-256 checks passed. Downloads were +0.389% (three wins each), uploads
−0.399% (two Rust wins, four Go wins), within the 5% criterion. The old
−49.1% download gap was not observed here. This does not isolate the effect
of the build on the previous path. Rust recorded 1,189 sender samples;
stock Go logged Startup, Drain and ProbeBW but not equivalent per-ACK
data. Neither result called for another congestion controller change.

This run used `9fb57d7c9488`, **before** the server warm-up change below.
Median client launch to listener was 3.755 vs 1.535 s; socket handoff to
authenticated connection took 2.168 vs 0.105 s. Go's 5.570 s first trial
included 5.081 s waiting for the rendezvous response.

### ARM64 WAN: first QUIC handshake and client readiness (2027-01-01, UTC+08:00)

Return to the Linux client → Router A path, not Router B. The same
`app/v2.14.1` client build (`b63805f724bc`) on both sides of each comparison
logged handshake completion and successful HTTP 233 in addition to the
existing phase boundaries. Each pair used fresh server processes, credentials
and client sockets. Start the client after registration, with no explicit
wait for TLS warm-up. Check the public QUIC peer, TLS and a forwarded health
response. These were not throughput tests.

The first six rounds alternated old/new pair order and Rust/Go client order.
Six more new-build pairs exchanged UDP 36472 and 36473. The last 12 pairs
were a separate timing control: launch both clients from a barrier (maximum
launch skew 0.824 ms), balancing port assignment in blocks of four. All 60
connections succeeded. Each cell below is **Rust / stock Go**, independent
medians in milliseconds. Phase medians need not add up to total readiness.

| Phase | Before, alternating (6) | Warm-up, alternating (12) | Warm-up, concurrent (12) |
|---|---:|---:|---:|
| STUN | 228 / 307 | 230 / 229 | 229 / 229 |
| Rendezvous | 466 / 530 | 467 / 467 | 695 / 798 |
| Hole punch | 247 / 247 | 247 / 234 | 249 / 233 |
| QUIC handshake | 2315 / 250 | 257 / 246 | 247 / 251 |
| Authentication | 249 / 250 | 250 / 241 | 251 / 244 |
| Local listener after auth | 0.45 / 0.63 | 0.58 / 0.53 | 0.52 / 0.57 |
| Launch to listener | 3759 / 1731 | 1794 / 1431 | 1772 / 1915 |

The original delay preceded the server's first TLS response. Local profiling
located first-use entropy collection in AWS-LC. Build `282299a3b237` primes
the configured TLS random source on a blocking worker while registering;
it discards the sample and changes neither verification nor retransmissions.
In the alternating trials the server took 2067.335 ms vs 1.231 ms from
consuming the last ClientHello fragment to generating Initial CRYPTO. Warm-up
itself still took 2085 ms and finished before all measured handshakes. A
client arriving immediately at process start can still wait for it.

**The 10% readiness criterion was not consistently met.** Alternating
launches were +23.8% before exchanging ports and +25.9% after, +25.4%
overall. Concurrent launches were −7.5% with six wins each. Do not pool
the two designs. The median absolute within-pair difference **before QUIC**
was 157 ms alternating vs 15 ms concurrent. Time-varying conditions affect
the comparison but do not explain every delayed authentication.

The longest trial (concurrent pair 11, Rust 10.165 s vs Go 2.993 s) is
included. Rust took 1.997 s to QUIC handoff, 0.451 s for the handshake and
7.717 s to complete authentication. The client repeatedly sent 616-byte
1-RTT packets during loss detection. The server logged three probe timeouts
between connection establishment and authentication. These records cannot
locate individual drops or show that password checking took 7.717 s.

Both routers matched their pre-test process and startup snapshots, network
and firewall configuration, interfaces, routes and filtered firewall rules.
Neither had a UDP 443 or 8443 listener before or after. Temporary listeners,
credentials, identities and router staging directories were removed.

### Realms first flight: what the previous 30 pairs can distinguish (2026-12-31 HST)

Count launch-to-QUIC times over 1 s separately: 3/6 vs 5/6 before warm-up,
9/12 vs 1/12 after warm-up (alternating), 9/12 vs 9/12 after warm-up
(concurrent). Both sides used the **same Go client**. In the alternating
warm-up group Rust trials 3, 4, 5, 9 and 11 already spent 349–375 ms on
client STUN, **before** the first rendezvous request. Trials 5, 7 and 12
spent over 500 ms on rendezvous; trials 2, 7 and 10 spent 429–458 ms on
punching. These sets overlap. Go trial 6 took 324 ms on STUN. In the
concurrent control, the median absolute STUN difference was just 2.18 ms.

Source comparison with `app/v2.14.1`:

- `app/cmd/client.go` and `extras/realm/stun.go` use the same three defaults
  as `hy-nat/src/stun.rs` (three STUN servers on port 3478). Resolve names
  in sequence, then send to all distinct eligible targets before collecting
  replies; no periodic STUN retransmission. Both use a 4 s default budget.
  Rust can finish after a 250 ms grace period for agreeing single-family
  mappings; that code is not running in the measured Go client.
- `app/cmd/server.go` and `hy-realm/src/runtime.rs` cache mappings for 10 s,
  answer the event with a fresh-address POST (4 s limit), then punch. Go
  coalesces concurrent refreshes and allows HTTP connection reuse; Rust
  avoids reusing idle connections. The measured alternating rendezvous
  medians were both 467 ms. There was no per-request connection trace to
  establish reuse as the cause of a slow sample.
- `extras/realm/server_punch.go` sends Hello **before** waiting for packets.
  The old Rust loop raced its first timer tick against incoming messages:
  a valid incoming Hello could end the attempt with just an Ack sent back.
  On an already writable local socket the old loop produced no Hello on
  its first poll. Send explicitly before selecting, keeping the 100 ms
  retry interval, 10 s timeout, candidate checks, nonce checks and Ack.
  The local regression establishes ordering, not historical packet loss.

### First-flight WAN retest (2026-12-31, 21:12:28–21:15:57 HST)

New series only: 12 alternating pairs, Linux client `b63805f724bc` to
Router A, Rust `23e126a9e00b` vs stock Go v2.14.1. Swap the two temporary
UDP ports after pair 6. Start fresh processes and credentials each pair;
all 24 connections passed public peer, TLS and forwarded health checks.
No exclusions. Median launch to listener was **1.90541 vs 1.86227 s
(+2.32%, within 10%)**. Rust was faster in 4 pairs, Go in 8. Ranges were
1.650–2.321 vs 1.388–2.530 s. The slowest Rust trial (8) included 1.079 s
of authentication; the slowest Go trial (1) included 1.127 s of punching.

Median client phases, Rust / Go in ms: STUN 230 / 230, rendezvous 466 / 466,
punch 486 / 233, QUIC handshake 251 / 242, authentication 243 / 252, local
listener after authentication 0.50 / 0.58. Pre-QUIC exceeded 1 s in 9 vs 7
trials. Rust server address collection took 1–2 µs, but posting addresses
and awaiting the HTTP reply took 462–948 ms. In pairs 4, 7, 9 and 11 that
POST alone lasted 253–485 ms longer than the client's entire rendezvous
request. The rendezvous can release the client before the server gets HTTP
204. Both builds in this comparison waited for that reply before punching.

The relative target was met **in this run**. Neither absolute median was
faster than in the earlier alternating run; the results cannot attribute
the change in relative gap to first-flight ordering alone. No change was
made to retry budgets or authentication. Both router snapshots matched
before and after, and all temporary listeners and credentials were removed.

### Overlap address publication and punching (2026-12-31, 22:07–22:16 HST)

The Rust server now starts UDP probing while the address POST is in flight.
It still completes the POST and gives a silent peer the full retry budget
afterwards. The two server timers overlap; do not sum them. In six pairs
the server accepted a valid UDP packet 245–261 ms before the POST finished.

The same client compared Rust `fa9dba865830` with Go v2.14.1 on Router A.
All 30 pairs are included, 15 with each implementation first, swapping
temporary ports after pair 15. All 60 public peer, TLS and health checks
passed. Times below are client measurements in ms. Differences are medians
of Rust minus Go within pairs, with 95% percentile bootstrap intervals
from 100,000 resamples of pairs.

- Punching: 68 vs 234, paired difference −165 [−172, −161]. Rust was
  faster in all 30 pairs. Probing before the client receives the addresses
  shortens this phase without changing the physical RTT.
- Launch to listener: 1679 vs 1707, paired difference −74 [−345, 199].
  The interval includes zero. The earlier 12-pair series is not pooled here.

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

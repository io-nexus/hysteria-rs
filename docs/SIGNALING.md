# Hole punching over an existing connection

When two devices already share an authenticated channel (an HTTPS
long-poll or WebSocket to the application's own server, an existing QUIC
or TCP session), `hy_link::signaling` uses that channel to exchange
candidate addresses instead of a Realms rendezvous. STUN is still needed so
each side learns its public address. The punched UDP socket then carries
Hysteria 2 with the usual certificate pin and device credential, so the
application channel never has to be trusted with the data path.

This is an extension, not the Realms protocol. Official Hysteria peers do
not speak it.

## Messages

Both are JSON, sent as one message on the application channel.

```json
{"v":1,"kind":"offer","session":"<32 hex>","from_device":"c-...","to_device":"s-...",
 "issued_at_ms":1798350000000,"addresses":["198.51.100.3:40048","10.2.0.2:40048"],
 "nonce":"<32 hex>","obfs":"<64 hex>"}

{"v":1,"kind":"answer","session":"<same 32 hex>","from_device":"s-...","to_device":"c-...",
 "addresses":["198.51.100.2:56255","10.1.0.2:56255"]}
```

`nonce` and `obfs` are the per-attempt punch secret, exactly as in Realms.
The responder refuses an offer that is addressed to another device, older
than 60 seconds (or more than 60 seconds in the future), or whose session
ID it has already seen. The initiator ignores answers with another session
ID and rejects an answer from the wrong device. Each attempt uses a fresh
session ID and punch secret.

The channel is borrowed, never closed: after a failed attempt the
application keeps using it, and can retry.

## Rust API

Implement `SignalChannel` over the connection you already have:

```rust
use hy_link::signaling::{SignalChannel, SignalError};

struct MyChannel { /* your WebSocket, HTTPS long-poll, ... */ }

impl SignalChannel for MyChannel {
    async fn send(&self, msg: Vec<u8>) -> Result<(), SignalError> { /* ... */ }
    async fn recv(&self) -> Result<Vec<u8>, SignalError> { /* ... */ }
}
```

Server side, on the socket of the running Hysteria server:

```rust
let srv = hy_link::serve(&identity, opts).await?;
let responder = srv.signal_responder(identity.device_id(), stun_servers);
// when an offer arrives on your channel:
let answer = responder.handle_offer(&offer_bytes).await?;
channel.send(answer).await?;
```

Client side:

```rust
use hy_link::signaling::{connect_via, connect_auto, SignalConnect};

let opts = SignalConnect { my_device_id: my_id, answer_timeout: Duration::from_secs(10) };
// only this route:
let c = connect_via(&target, &channel, &opts).await?;
// or together with direct/Realms, first success wins, network failures fall back:
let c = connect_auto(&target, &channel, &opts, hy_link::RouteMode::Auto).await?;
let stream = c.client.tcp("127.0.0.1:5900").await?;
```

`c.route` reports the route used (`signaling`), the peer address and the
punch evidence (candidates on both sides, timings).

## Example and command line

`crates/hy-link/examples/signaling.rs` is a complete, minimal program. Its
"existing channel" is a toy TCP relay that pairs two connections with the
same room secret; replace it with your own channel. The identity and the
pairing come from the normal CLI:

```
# server host
hysteria-rs --state-dir /srv/hy server init
hysteria-rs --state-dir /srv/hy server add-device --name laptop --allow 127.0.0.1:5900 \
    --stun stun.example.com:3478 --out laptop.invite

# client host
HYSTERIA_RS_INVITE_PASSPHRASE=... hysteria-rs --state-dir ~/.hy client import --invite laptop.invite
hysteria-rs --state-dir ~/.hy client list          # shows the server device ID

# relay host, server host, client host
HYSIG_ROOM=<secret> cargo run --release -p hy-link --example signaling -- relay 0.0.0.0:7000
HYSIG_ROOM=<secret> cargo run --release -p hy-link --example signaling -- server /srv/hy/server relay.example.com:7000 stun.example.com:3478
HYSIG_ROOM=<secret> cargo run --release -p hy-link --example signaling -- client ~/.hy/client <server-device-id> relay.example.com:7000 127.0.0.1:5900
```

The client prints a JSON report with the route, peer and SHA-256 check of
4 MiB sent through the punched connection. The e2e scenario `signaling`
runs this across the two-NAT lab with no rendezvous running.

# Roadmap

Work proceeds in independently testable steps, each committed on its own.

0. Protocol core: Hysteria 2 client and server, STUN, punch packets, shared
   UDP socket. Interop with the official implementation over direct UDP.
1. Persistent identity and configuration: device identity, TLS certificate,
   random realm name, created once and reused across restarts.
2. Realms interop and direct connections: Rust and official clients and
   servers through the official rendezvous server.
3. Restarts, network changes and failure handling.
4. Per-device authorization and revocation.
5. Hole punching over an application's existing authenticated connection.

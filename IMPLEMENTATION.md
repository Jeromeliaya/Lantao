# Implementation checklist

- [x] Replace the placeholder with bounded wire framing and delivery-based ACK/replay.
- [ ] Certificate-validated TCP/TLS and QUIC transports, authenticated resume.
- [ ] SOCKS5 TCP, dual-path reconnect, half-close and manual migration.
- [ ] SOCKS5 UDP with QUIC DATAGRAM fragmentation and TCP fallback.
- [ ] Configuration generation, invitation import, CLI and installation scripts.
- [ ] Real network end-to-end tests, migration with one target connection, installer smoke tests.

This is a custom ALPN protocol; it does not claim HTTP/MASQUE compatibility or third-party client compatibility. A resume must never create a replacement target TCP socket. This is an experimental implementation, not a security audit or a measured performance claim.

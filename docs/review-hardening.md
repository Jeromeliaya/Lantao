# Reliability and boundary hardening

This note records the hardening applied after the v0.1.2 code review. It does not change the wire protocol or configuration format.

## Local TCP delivery

`Peer::deliver` now accepts validated receive data into the receiver's window-bounded ready queue and wakes a dedicated local writer. It no longer holds receive/delivery ownership while awaiting bounded Tokio-channel capacity. A stalled local reader therefore cannot pin the carrier's delivery path; ordered bytes remain bounded by the receive window and are acknowledged only after successful local writes. The regression tests cover a stalled duplex writer and concurrent replay of an already accepted prefix.

## Target policy and handshake boundaries

The target ACL applies IPv4 policy to IPv4-mapped, IPv4-compatible, NAT64, 6to4, and Teredo embedded addresses. It also rejects IPv6 site-local and IPv4 192.88.99/24 relay addresses. The replay cache rejects timestamps beyond the configured window and caps future skew at 30 seconds, preventing far-future entries from occupying replay capacity for an extended period. Authenticated request-preparation failures still produce the protocol error frame, but expose only `request rejected`; detailed causes remain in server-side errors/logging.

Fallback host lookups now use the same bounded, positive/negative DNS cache and in-flight coalescing as target lookups. A failed lookup is briefly cached rather than allowing repeated unauthenticated probes to trigger a DNS burst. Cancellation removes the in-flight entry so later probes can retry.

## HTTP forwarding

Plain HTTP proxy forwarding removes proxy credentials and hop-by-hop fields, including fields nominated by `Connection`, using case-insensitive token matching. `Host`, `Content-Length`, and validated `Transfer-Encoding: chunked` remain when needed to preserve the body boundary because the body is forwarded verbatim. Unsupported transfer codings, stacked transfer codings, and requests that combine `Transfer-Encoding` with `Content-Length` are rejected rather than risk ambiguous framing.

## UDP fragmentation recovery

Multi-fragment sends enter the bounded resend cache before the first fragment is attempted, so a receiver can NACK a missing suffix after a partial send or while later fragments are blocked. Resend limits and counters advance only after at least one requested fragment is accepted by Quinn; the fragment counter advances per successful fragment. A datagram that is entirely blocked before any fragment reaches the receiver still cannot elicit a NACK; this change improves partial-send recovery but does not add an unbounded or blocking send queue.

## Validation

The project CI already runs formatting, workspace tests, release library tests, Windows tests, MSRV checks, Clippy, documentation, and dependency audit. New regression coverage lives alongside the affected modules; no separate CI workflow was needed.

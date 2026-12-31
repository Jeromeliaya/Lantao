# UDP DATAGRAM Loss Recovery

SOCKS5 `UDP ASSOCIATE` associations use QUIC `DATAGRAM` frames by default.
QUIC streams retransmit lost bytes, but datagrams are unreliable: a lost
datagram is simply gone. Lantao fragments UDP payloads larger than
`FRAGMENT_DATA = 1150` bytes into several datagrams (plus the 8-byte fragment
header, each datagram stays within the 1200-byte size receivers accept);
before this change, losing any one fragment discarded the entire UDP message
with no recovery.

This document describes the bounded selective-retransmission layer added on
top of QUIC datagrams, its wire format, and its compatibility properties.

## Scope

- **Multi-fragment messages only.** A message that fits in one datagram keeps
  plain unreliable-UDP semantics: it is never cached and never retransmitted.
  Applications that need reliability for single datagrams (DNS over TCP,
  QUIC, or `allow_udp_tcp_fallback`) are unaffected.
- **Bounded effort.** Recovery is a best-effort repair for occasional loss,
  not a reliable transport. Each message triggers at most two NACKs, each
  cached message is retransmitted at most twice, and the retransmission cache
  holds at most `128` messages / `2 MiB` with a TTL of
  `clamp(3 × RTT, 5 s, 15 s)`.
- **Per-message failures do not end the association.** A fragment that cannot
  be built or sent (payload above the datagram limit, path MTU too small,
  datagram support unavailable) drops only that message; only a lost QUIC
  connection terminates the association.
- **TCP fallback unchanged.** When `allow_udp_tcp_fallback` routes
  `UDP ASSOCIATE` over TCP/TLS (`Frame::Datagram`), TCP retransmission already
  provides reliability.

## Mechanism

1. **Sender cache.** `FragmentSender::send_packet` assigns a message id,
   splits the encoded `Packet` into fragments, and — only when the message has
   more than one fragment — stores the fragment list in a bounded
   `FragmentCache` before sending.
2. **Receiver NACK timer.** `Reassembly::push` starts a NACK timer for every
   incomplete multi-fragment message. Both the server association loop and the
   client loop refresh `Reassembly::set_rtt(conn.rtt())` on each iteration and
   drive the timer with a `tokio::select!` branch
   (`Reassembly::next_nack_deadline` / `take_due_nacks`).
3. **Selective NACK.** When the timer fires, the receiver builds a control
   datagram carrying the message id and a `128`-bit bitmap of the fragments
   still missing. If the message is still incomplete after the retry delay,
   one more NACK is sent. Both delays adapt to the current QUIC RTT:
   - Initial reordering grace period:
     `clamp(RTT / 4, NACK_INITIAL_DELAY = 20 ms, NACK_INITIAL_DELAY_MAX = 100 ms)`.
     On high-RTT paths fragments that are merely still in flight are not
     requested prematurely, preserving the bounded repair budget.
   - Retry delay:
     `clamp(1.5 × RTT, NACK_RETRY_DELAY = 40 ms, NACK_RETRY_DELAY_MAX = 2.5 s)`.
     The cap keeps the second NACK inside the sender's minimum cache lifetime.

   After `MAX_NACKS_PER_MESSAGE = 2` NACKs the receiver stops asking.
4. **Sender response.** On receiving a control datagram, the sender's loop
   calls `FragmentSender::handle_nack`. If the message is still cached, has
   not exceeded `MAX_RESENDS_PER_MESSAGE = 2`, and the bitmap is non-empty,
   only the requested fragments are resent. A message that is actively being
   repaired is moved to the back of the cache and gets a fresh eviction lease,
   so a burst of newer traffic cannot push it out before the next NACK. NACK
   datagrams are never fed to `Reassembly`.
5. **Completion.** As soon as the missing fragments arrive, the message is
   reassembled in fragment order and delivered, and the NACK timer disappears with
   the entry. The receiver remembers up to 1024 completed multi-fragment message IDs
   for at most 15 seconds, without retaining payloads. Late retransmissions for a
   remembered ID are ignored instead of restarting reassembly and NACKs. Duplicate
   arrivals do not extend the lease; capacity pressure evicts the oldest ID. After
   expiry/eviction an ID can be reused. This is bounded duplicate suppression, not
   exactly-once delivery, and single-fragment UDP semantics remain unchanged.

The sender's cache is keyed by message id and ordered by eviction lease.
Incomplete reassemblies and cached sent fragments share the same lifetime,
`clamp(3 × RTT, 5 s, 15 s)`, so on high-RTT paths the second NACK and its
retransmission still land inside the window. Expired entries are dropped
before every insert and lookup; when the message-count or byte budget is
exceeded the oldest entries are evicted first. The lease refresh is bounded by
`MAX_RESENDS_PER_MESSAGE`, and memory stays strictly capped by the count and
byte budgets regardless of TTL.

## Observability

Each UDP-over-QUIC association fills a shared `RecoveryCounters` from both
sides: the receiver counts scheduled NACKs, messages delivered after a NACK
(`messages_recovered`), and incomplete messages dropped after repair attempts
(`messages_abandoned`); the sender counts accepted NACKs, retransmitted
fragments, and NACKs it could not answer (`resend_misses`). The client admin
status preserves the sum over active associations as `udp_recovery` in
`status --json` (and as a `UDP recovery:` line in the plain-text `status`
command). The additive `udp_recovery_total` field / `UDP recovery total:` line
includes both active associations and a fixed-size aggregate of retired associations,
so closing an association no longer erases its contribution to that total. Totals
last for the lifetime of the client Hub, not across process restarts. Retirement and
status take the same registry lock to avoid missing or double-counting an association.
Degraded TCP-fallback associations report zeroes.

Both snapshots also expose `messages_sent` (all fragments accepted locally by Quinn),
`messages_dropped` (framing/send failures, potentially after a partial send), and
`duplicate_fragments_dropped` (identical in-progress or remembered-completed
fragments ignored by the receiver). Local acceptance is not peer/target delivery;
these counters are not a measurement of network loss or an exactly-once guarantee.
Recovery counters combine both directions of one association, and their atomic
loads are a concurrent snapshot rather than a transaction.

## Wire format

A NACK is a single QUIC datagram (all fields big-endian):

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | `0x4c544e4b` (`"LTNK"`) |
| 4 | 2 | fragment index | `0` |
| 6 | 2 | fragment count | `0` |
| 8 | 4 | message id | id of the incomplete message |
| 12 | 16 | missing bitmap | bit `i` set when fragment `i` is missing |

Total length: `28` bytes (`FRAGMENT_HEADER + 4 + MAX_FRAGMENTS / 8`).

`parse_nack` accepts a datagram only when its length is exactly `28`, the
magic matches, and both index and count are zero. Ordinary data fragments
always have a non-zero count, so they can never be mistaken for a NACK.

## Compatibility

The control datagram is deliberately shaped to be inert for peers that predate
this feature. An old receiver parses every datagram with the existing fragment
header, sees `count == 0`, treats it as malformed, and calls
`Reassembly::remove(message_id)`. The only id it touches is the value of the
magic constant (`0x4c544e4b`), not the id of any message in flight in
practice, and no other state changes. Old receivers simply keep their previous
behavior: lost multi-fragment messages are dropped. Old senders ignore NACKs
because they never emit a datagram that parses as one, and new receivers then
give up after their bounded NACKs.

No configuration flag or wire-version bump is required.

## Tests

`src/udp.rs` unit tests cover:

- NACK scheduling, selective bitmaps, RTT-adaptive initial and retry delays,
  the per-message limit, and RTT-scaled TTL bounds;
- `parse_nack` acceptance and rejection of malformed, trailing, or
  fragment-shaped datagrams;
- inert handling of a NACK by a legacy `Reassembly`;
- cache eviction by message count, bytes, TTL, and resend limits, plus lease
  retention for messages under active repair;
- recovery counters (NACKs, resends, misses, recovered and abandoned
  messages) and per-message drop behaviour for oversized payloads/datagrams;
- fragment sizing at 1150-byte chunks within the 1200-byte receiver limit;
- completed-message suppression for late retransmissions, fixed leases, capacity
  eviction, ID reuse after expiry, and unchanged single-fragment duplicate semantics;
- an end-to-end QUIC test (`quic_nack_recovers_a_lost_fragment`) that drops
  the middle fragment of a multi-fragment message, lets the receiver's NACK
  timer ask for it, and verifies the sender's cached retransmission completes
  reassembly.

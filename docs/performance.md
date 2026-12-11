# Wire v3 performance iteration

This iteration preserves the wire v3 record layout and authentication inputs.
Application versions and wire versions are separate: installing an earlier
application tag selects that application's implementation, not a negotiated new
wire format. Wire v4 is outside this work.

## Compatible runtime changes

TCP mux drains a bounded lookahead queue in round-robin stream order, preserving
same-stream lifecycle ordering. Batches are limited to 32 frames and 256 KiB of
encoded records; the lookahead is limited to 256 frames and 1 MiB. Control traffic
retains priority except when an already-selected deferred frame must be emitted
first to preserve ordering. Cancellation interrupts blocked writes. Replay logs
store shared byte slices so partial ACKs trim a slice rather than move the tail;
the public frame encoding and HMAC inputs remain unchanged. Resumable retirement
flushes a pending final ACK before CLOSE, shuts down the buffered carrier, and waits
up to 250 ms for carrier completion before cancelling the shared Peer. This prevents
normal short-session churn from retaining server admission credits until idle expiry.
A regression test completes 96 sessions on each forced carrier under an eight-session
server credit limit.

`adaptive_carrier = true` (client default) chooses the first carrier for new direct
or resumable sessions using measured transport-open time, not application RTT or
throughput. TCP and QUIC each need three fresh samples; a preference switch requires
at least 25% plus 5 ms advantage and 30 seconds since the previous switch. At most
one new session every 30 seconds explores the other enabled carrier. Samples expire
after 120 seconds, failures contribute a 4000 ms penalty, and the EWMA weight for
a new sample is 0.25. Existing healthy sessions are not automatically migrated.
Explicit single-carrier settings, QUIC cooldown and UDP fallback retain their roles.
Set `adaptive_carrier = false` for configured-preference selection.

`session_buffer_budget_bytes` is an admission-credit budget, not a hard buffer or
RSS ceiling. Defaults are 256 MiB per client instance and 1 GiB per server instance,
with a shared 1 GiB process-wide credit ceiling across instances. Charges are:

| Mode | Charge per admitted session |
| --- | --- |
| Direct fast path | 512 KiB |
| Resumable | `2 * window_bytes + 8 MiB` (16 MiB at the default window) |
| UDP association | 8 MiB |

Direct credits estimate the two copy buffers plus overhead and do **not** reserve
the full possible TCP mux receive queue. Shared mux/QUIC pools, TLS allocations,
allocator metadata and kernel buffers are outside this accounting. Consequently,
actual memory can exceed the credit budget. Capacity exhaustion rejects new
sessions; it does not reclaim existing sessions or shrink their windows. Reservations
are released on failed setup/cancellation/completion; resumable reservations follow
the Peer until its last task/carrier owner is dropped. Budget size is validated,
and an undersized server budget may admit direct sessions while rejecting more
expensive resumable/UDP modes. Tune deliberately for expected concurrency.

Client JSON status exposes `session_budget` with `reserved_bytes`, `limit_bytes`,
`rejected`, `process_reserved_bytes` and `process_limit_bytes`. These counters measure
admission credits and failures, not allocator usage. Server rejection errors remain
in logs; there is no new public management endpoint.

## Reproducible baseline

Run the same script against each build on the same machine, keeping build profile,
CPU conditions and workload identical:

```sh
python3 scripts/benchmark-runtime.py --bin-dir /path/to/baseline \
  --runs 5 --report baseline.json
python3 scripts/benchmark-runtime.py --bin-dir target/release \
  --runs 5 --report candidate.json
```

The default workload combines two bulk request/echo connections (16 MiB each)
with four workers making 50 separate small proxy connections each. It forces TCP
and QUIC separately, warms the transport pool, records every small-request latency,
and reports interpolated P50/P95/P99, aggregate bulk throughput, process CPU time,
and Linux RSS sampled every 20 ms. Setup and warm-up are outside the timed workload.
Bulk transfers use 64 KiB request/echo blocks; this is a reproducible competition
workload, not a maximum one-way throughput test. Small-request latency includes
SOCKS setup, remote target connection and echo. It is not pure carrier RTT.

Use `--resumable` to disable the direct fast path and exercise application ACK and
replay buffers. It must be measured separately from the default fast-path workload.
Raw results include platform, Python version, binary versions, runner and parameters.
No configuration secrets or invitation links are included in the report.

Unshaped loopback measurements do not establish WAN performance. The manual
`Performance comparison` GitHub workflow compares a release baseline with the
checked-out candidate in a fresh network namespace. Only transport packets to or
from `127.0.0.2` enter the netem queue; local SOCKS and echo connections are not
shaped. Scenarios are clean loopback, 25 ms one-way delay/50 Mbit/s, and 50 ms
one-way delay/1% random loss/20 Mbit/s. Direct and resumable modes are measured
separately; each build/carrier/scenario/mode runs three times.
Reports and qdisc counters before and after each build are retained as artifacts. Scenario labels are metadata,
not proof that an external shaper was enabled; inspect the workflow and counters.

The script does not change host networking. `benchmark-netem.sh` must run inside a
fresh Linux network namespace and refuses the PID 1 network namespace. The hosted
workflow creates the namespace with `sudo unshare --net`. Do not run network shaping
on a production proxy or reuse arbitrary pre-existing host qdiscs.

Compare distributions across repeated runs, including throughput, latency, CPU,
RSS and failure counts. Reject changes that improve one headline metric while
causing material regressions in another. A passing functional smoke is necessary
but does not prove a performance improvement. Resource samples exclude kernel
buffers and can miss transient peaks. Random loss, scheduler noise and shared
hosted hardware prevent treating small differences as universal speed gains.

# Runtime performance and resource controls

Runtime optimizations preserve the selected wire version's record layout and authentication inputs.
Application versions and wire versions are separate: installing an earlier
application tag selects that application's implementation, not a negotiated new
wire format. Current clients support v3 and v4; compare the same mode and wire
version when measuring changes to the runtime.

## Compatible runtime changes

Client TCP and QUIC dials deduplicate and interleave IPv4/IPv6 addresses, retaining
the resolver's first-family preference and each family's order. New attempts start
250 ms apart, with at most four in flight, a 4 s deadline per attempt and a 10 s
absolute deadline per address race. A refused or timed-out address releases its slot
and advances the next attempt immediately. If all four slots are occupied and another
address is due, the oldest pending dial gives way to that address. The final group keeps
the entire remaining deadline, so four hung addresses cannot permanently hide a usable
later address. TCP attempts include certificate and ALPN validation in the TLS handshake
before selecting a winner; a fast TCP accept alone is insufficient. Winning or cancelling
the race drops all losing dial futures; TCP attempts still apply the Android socket protector.
Address races and the server's target connection loop start any attempt that is already
due synchronously at the top of the loop instead of waking through a zero-delay
`sleep_until(now)` select branch. On Windows an otherwise idle timer wheel can defer
that timer to the next system tick (about 15 ms), which delayed even the first dial of a
race or the first target connection of every request; the timer branch remains only for
attempts scheduled in the future.

The existing 12 s outer session-open timeout also covers DNS, cache refreshes and transport setup.

Each client shares a 30 s server address cache across TCP and QUIC. Concurrent
opens share the same lookup on a miss or refresh. When every cached address
fails, the client retries once with a fresh answer. A late failure reuses any
newer answer. Lookup failures reach current waiters and the next request can
try again. A cancelled lookup can be restarted by a waiter. Literal IP addresses
skip DNS and the retry. A single address starts dialing immediately with the
same 10 s deadline.

With `enable_quic = false`, startup skips the QUIC configuration, endpoints
and UDP sockets. A TCP-only client with mux disabled also skips the pool timer.
SOCKS5 UDP ASSOCIATE can still bind a local UDP socket on demand and use
UDP-over-TCP when both peers allow the fallback.

Plain HTTP uses an HTTP/1 driver to parse every request and its body boundary,
including persistent/pipelined requests, Content-Length and chunked framing.
Each client also keeps a small pool of idle upstream HTTP/1 connections keyed by the
selected origin authority, so consecutive requests to the same origin can reuse one
target session instead of opening a new one per request. The pool is client-wide and
bounded to four idle connections with a two-second idle lease, swept every 500 ms even
when no request arrives; an idle entry holds its target session and admission
reservation until reused or evicted. A connection returns to the pool only after the
response body reaches end of stream on a reusable connection; `Connection: close`,
HTTP/1.0 without keep-alive, protocol upgrades, body errors and abandoned or
interrupted responses never return a connection. A pooled connection that refuses a
request before serialization returns the request intact and the proxy falls back to a
fresh session, so a request is never duplicated. Admission exhaustion clears the idle
pool and retries reservation for a bounded time before returning 503.

Each request selects its own target stream, rewrites the URI and Host and strips
proxy-only/hop-by-hop headers in one in-place pass; physical TLS/QUIC carriers still use the existing
pools. Request and response bodies are streamed through a bounded 64 KiB bridge.
Dropping the HTTP driver half-closes its session and allows a drain bounded by
`path_timeout_secs` before cancellation. CONNECT continues as a raw byte tunnel.
Request headers retain the 16 KiB cap and 10 s read timeout; upstream response
headers have a 64 KiB cap. A later CONNECT requires a fresh client connection.

TCP mux drains a bounded lookahead queue in round-robin stream order, preserving
same-stream lifecycle ordering. After an idle receive wakes, it also collects records
already queued before constructing the first batch; it does not wait for future
records. A deterministic regression polls the writer into an empty receive, queues
Open/WindowUpdate/Data/Fin before its next poll, and checks that the first write
contains them in order. Batches are limited to 32 frames and 256 KiB of
encoded records; the lookahead is limited to 256 frames and 1 MiB. Control traffic
retains priority except when an already-selected deferred frame must be emitted
first to preserve ordering. Cancellation interrupts blocked writes. Data frames of
at least 32 KiB (half the 64 KiB chunk) reuse a bounded per-carrier pool of up to
eight 64 KiB write buffers; smaller frames keep exact allocations so a queued burst
of small frames cannot pin 64 KiB buffers. A pooled frame holds at most twice its
payload in buffer capacity. A buffer returns to its own carrier's pool when the
queued `Bytes` payload is dropped, whether copied into a write batch or discarded
with carrier teardown. After the server's mux carrier closes, stream handlers get a bounded 10 s
grace to finish in-flight work before the remaining tasks are aborted and reaped.
Replay logs
store shared byte slices so partial ACKs trim a slice rather than move the tail;
the public frame encoding and HMAC inputs remain unchanged. Resumable retirement
flushes a pending final ACK before CLOSE, then hands only the carrier IO to a drain
bounded by 250 ms. The drain retains neither the Peer nor its replay windows and
admission reservation; an already completed session can release those owners while
the carrier finishes buffered terminal records. Keeping the full session charge
through that transport drain can reject new short sessions under rapid churn even
when all preceding requests succeeded. This retains the QUIC receive half long
enough to consume CLOSE without holding completed application buffers.
A regression test completes 96 sessions on each forced carrier under an eight-session
server credit limit. A separate test runs four workers with 20 ordinary echo-close
requests each per forced carrier under sixteen-session client/server limits, without
waiting for credit recovery between requests. Local IO failure starts a terminal drain
and forbids new paths; failed writes or shutdowns are never acknowledged as successful
delivery. An existing
carrier can keep forwarding the reverse response until the local reader ends and its
bytes and FIN are acknowledged. This drain, ERROR reporting and blocked carrier IO
share one absolute deadline based on the session's `path_timeout`, without extending
it on progress or on another carrier. Receiving ERROR forbids reconnects immediately,
then drains the already accepted byte/FIN snapshot to the local endpoint before final
cancellation, within that same bound. ERROR retirement retains the carrier receive
half until remote EOF or the remaining failure deadline, allowing delayed terminal
records to survive retransmission before QUIC teardown. Server cancellation
also removes the session without waiting for the idle sweep. Separate regressions
cover reverse responses produced after write failure, queued DATA/FIN before ERROR,
no-carrier failure and failed ERROR writes. A real socket regression resets 24
established sessions per forced carrier with a response pending, under eight-session
client and server credit limits, and checks credit recovery.

With `pool_max_idle_secs = 0`, each client can establish up to four TCP mux
connections and four QUIC connections concurrently. Cancellation releases the
handshake slot. With reuse enabled, one connection attempt per carrier runs at a
time and waiters check the pool again. A healthy pooled connection with tracked
logical requests is exempt from idle eviction. The last logical release starts
its idle timer, even if the physical stream is still draining. Idle connections
are evicted without waiting for another open. Each UDP association over QUIC
owns its own connection until the association ends. These handshakes have a
separate limit of four in flight per client.

`adaptive_carrier = true` (client default) chooses the first carrier for new direct
or resumable sessions using measured transport-open time, not application RTT or
throughput. TCP and QUIC each need three fresh samples; a preference switch requires
at least 25% plus 5 ms advantage and 30 seconds since the previous switch. At most
one new session every 30 seconds explores the other enabled carrier. Samples expire
after 120 seconds, failures contribute a 4000 ms penalty, and the EWMA weight for
a new sample is 0.25. Pooled and fresh opens share the same score. An open deadline
counts as one failure. Skipping QUIC during cooldown contributes no sample. When a
switch and probe coincide, the switch wins and restarts the probe interval.
Existing healthy sessions are not automatically migrated.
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

TCP mux additionally reserves receive-window credit against a separate, shared
256 MiB process budget before advertising it. New streams use the 4 MiB preferred
window while total window reservations fit within the first half of that budget;
otherwise they retain the 256 KiB initial window. That leaves headroom to admit
more streams without revoking credit already granted to existing streams. Once
even the initial window cannot be reserved, a new stream is rejected/reset.
Consumed bytes replenish credit using a threshold adapted to the stream's actual
window. Closing, dropping or cancelling a stream releases queued payload and the
reservation, even if the reader's slot cache still owns its Arc.

This extra budget bounds queued mux payload bytes, not total RSS, Bytes backing
allocation capacity, QUIC receive buffers, TLS state or kernel socket buffers.

Client JSON status exposes `session_budget` with `reserved_bytes`, `limit_bytes`,
`rejected`, `process_reserved_bytes` and `process_limit_bytes`. These counters measure
admission credits and failures, not allocator usage. Server rejection errors remain
in logs; there is no new public management endpoint.

`session_budget.mux_receive` reports process-wide `reserved_window_bytes`,
`queued_payload_bytes`, `peak_queued_payload_bytes`, `limit_bytes` and
`rejected_streams`. These are concurrent counters rather than an atomic RSS
snapshot; the peak is retained for the lifetime of the process.

Client JSON status also exposes a `transport` object with process-local counters
since startup: `dns_lookups`, `dns_cache_hits`, `dns_refresh_after_failure`,
`connect_races`, `connect_races_timed_out`, `connect_attempts`,
`connect_attempt_timeouts`, `connect_attempts_evicted`, `mux_pool_reused`,
`mux_pool_scale_ups`, `mux_pool_fresh`, `mux_pool_evicted`, `quic_pool_reused`,
`quic_pool_scale_ups`, `quic_pool_fresh`, `quic_pool_evicted` and
`carrier_switches`. Pool evictions include entries discarded as closed, idle-expired
or failed on reuse. These counters are diagnostic only; they do not change dialing,
pool or carrier-selection behaviour, and they reset when the client restarts.

## Coverage and pending performance gates

The address-race regressions use Tokio virtual time to check a usable fifth
address behind four stalled attempts, the total deadline, the concurrency cap,
and cancellation cleanup. A real TCP/TLS test keeps one listener from answering
ClientHello while a second listener completes authenticated TLS and echo.
UDP regressions combine a missing fragment burst with reordering and late duplicate
resends, and check fixed completion leases and ID reuse. HTTP end-to-end coverage
abandons an active large response under small session budgets, waits for credit
recovery, then completes another request on both forced carriers and both modes.
Mux regressions check pooled write-buffer reuse, the per-carrier pool bound, that
small frames bypass the pool, and that stream-handler drain waits for quick handlers
before aborting stuck ones after the grace period. Address-race and DNS-cache
regressions also assert the diagnostic counters. HTTP regressions assert that
sequential same-origin requests reuse one origin connection, that pipelined requests to
two origins keep per-origin connections instead of opening one per request, that
`Connection: close` responses are not pooled, that an
idle pooled connection expires while the origin stays open, and that admission pressure
evicts the idle pool before returning 503.

A local Windows loopback measurement (in-process client/server fixture, one keep-alive
downstream connection, 200 sequential `GET` requests with a 2-byte response, no
network shaping) showed the following medians for request-to-response latency:

| Build | Resumable P50 / P95 | Direct P50 / P95 |
| --- | --- | --- |
| Before timer fix and HTTP pool | 4.15 ms / 27.8 ms | 15.6 ms / 30.6 ms |
| After synchronous due-attempt start | 2.52 ms / 4.03 ms | 1.64 ms / 3.15 ms |
| After bounded HTTP upstream pool | 1.06 ms / 1.88 ms | 0.90 ms / 1.51 ms |

The same fixture measured about 0.12 ms P50 for direct keep-alive requests to the
origin without the proxy. These numbers include local hyper parsing and the test
harness; they are not WAN throughput or recovery evidence, and the 15 ms Windows timer
tick is platform-specific.

These are functional/resource regressions, not throughput or WAN-loss evidence.
The baseline below still measures SOCKS TCP echo over IPv4 loopback; it does not
measure dual-stack blackholes or UDP DATAGRAM recovery rates. Those need separate
workloads and full normal/reverse-order Linux namespace runs before performance claims.
The bounded HTTP upstream pool above is covered by loopback regression and local
keep-alive measurements only; its WAN benefit (for example avoiding a per-request
HELLO/READY round trip in resumable mode) still needs a hosted HTTP workload. No
unbounded target pool, resend queue, or increased recovery budget is introduced.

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
The default `--close-mode graceful` half-closes the request direction, verifies the
response trailer produced after request EOF, and reads response EOF before the
worker opens another connection. Echo latency (`small_request_ms`) ends when the
payload is received; full request completion (`small_request_complete_ms`) and
close latency (`small_close_ms`, plus `bulk[].close_ms`) are reported separately.
Bulk throughput excludes close time, while wall time and resource samples include it.
Bulk transfers use 64 KiB request/echo blocks; this is a reproducible competition
workload, not a maximum one-way throughput test. Small-request latency includes
SOCKS setup, remote target connection and echo. It is not pure carrier RTT.

`--close-mode echo-close` preserves the earlier workload that closes immediately
after echo without reading the target's response tail. It represents an early local
disconnect and can produce terminal local IO errors; its results must not be mixed
with graceful-completion distributions. The hosted loss scenario also runs this
workload separately against the candidate as a lifecycle regression, with the same
default admission budgets. No budget increase, request retry or ignored request
failure is used to pass either workload.

Use `--resumable` to disable the direct fast path and exercise application ACK and
replay buffers. It must be measured separately from the default fast-path workload.
Forced-carrier comparisons do not measure whether adaptive selection chooses the
better path when TCP and QUIC experience different network conditions.
Raw results include platform, Python version, binary versions and hashes, runner,
parameters and the hosted commit/run identity. Schema 2 replaces the report before
reading binary identities or starting cases. It preserves failed cases, partial
attempt/echo/completion counters, worker errors and bounded runtime logs, and
separates the active case from cases that did not run. A failure still exits nonzero;
remaining repetitions and the other carrier are attempted. The namespace runner
retains before/after counters on workload failure, finishes the remaining comparisons
and returns failure if any workload failed. A forced process kill may leave only an
in-progress report. No configuration secrets or invitation links are included.

For startup diagnosis, `--trace-requests` retains every small request's worker,
zero-based index and start time relative to the workload, with separate SOCKS connect,
send, echo and close durations. The start-time origin precedes executor creation;
`send_ms` measures local `sendall`. SOCKS success precedes remote carrier setup, so
`echo_ms` includes any remote connection, HELLO/READY and echo waiting. A short
`connect_ms` cannot rule out a fresh transport handshake. Trace mode enables client
pool/handshake debug events and retains successful as well as failed runtime logs,
with a 1 MiB bound per log preserving its beginning and tail and marking truncation.
The workload's Unix timestamp and local proxy source port help align pool events
with each request; an independent attach ID distinguishes simultaneous handshakes.
For graceful closes, traced small requests and bulk flows split `close_ms` into
`shutdown_ms` (local `SHUT_WR`), `trailer_ms` (through the verified response trailer)
and `eof_ms` (remaining wait for response EOF). These consecutive intervals include
trace overhead and do not isolate transport RTT or internal drain time. Failed small
requests retain `stage` and, during close, `close_stage` (`shutdown`, `trailer` or
`eof`) with preceding completed intervals. No request is retried. The extra clock
reads are disabled in formal runs. `--disable-mux` is an optional TCP control using separate TLS
connections. The workflow's `diagnostic = true` runs three process repetitions of the
same 2 × 4 MiB bulk / 4 × 20 × 256 B small load under latency and loss, comparing
baseline and candidate with TCP mux, separate TCP TLS, and QUIC. Trace reports and
artifacts have distinct names. These controls investigate causality; they do not
replace the full default comparison, and no initial requests are removed from metrics.

The initial pre-release [comparison run](https://github.com/Jeromeliaya/Lantao/actions/runs/48777000620)
failed in the candidate loss/resumable/TCP case with client admission exhaustion and
an unexpected EOF. That failed run is retained as failure evidence, not speedup
proof. Investigation exposed unreported local writer errors and nonterminal handling
of peer ERROR; the lifecycle regressions above exercise both repairs. The subsequent
[normal-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48787844625) and
[reverse-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48787849799) runs at
`e0bb0f3` passed all graceful cases but each failed one candidate echo-close case
with admission exhaustion. Follow-up deterministic tests reproduced completed-session
ownership retained through normal carrier drain, as described above. These hosted
runs remain failure evidence and do not satisfy the release gate. At `1f56dd0`, the
[normal-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48793187666) and
[reverse-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48793192834)
workflows completed all cases, but metric review still rejected that candidate:
resumable latency/TCP echo P95 medians increased from 76.44 to 110.58 ms and from
67.29 to 111.43 ms respectively; P99 increased from about 114 to 172 ms in both
orders. Additional slow samples occurred among each worker's first three requests.
They remain part of the official metrics. The stage trace controls above investigate
this repeatable regression; functional workflow success alone does not approve release.
Earlier metrics also used echo-close semantics and cannot be pooled with the graceful workload.

The subsequent [stage diagnostic](https://github.com/Jeromeliaya/Lantao/actions/runs/48801554827)
at `3fc0eb2` retained all requests and caught the same pool expansion in all twelve
candidate TCP mux/QUIC process cases across latency and loss. After warm-up, each
opened one extra connection for a worker's second request when physical stream
count reached eight. Under the latency scenario this added 107–116 ms of TCP
connection setup or 54–60 ms of QUIC setup; siblings could wait behind the same
connection lock. These requests carried all 256 initial bytes. Deterministic tests
confirmed that six live requests plus two completed transport drains reached the
soft expansion threshold while their physical owners correctly remained alive.

Soft pool selection now counts logical work separately from physical streams.
A guard covers connection opening, HELLO/READY and carrier execution, then releases
when the carrier returns; terminal transport drain retains its physical permit.
Ordinary IO and direct paths retain their logical load through IO ownership,
including half-close. Physical admission limits, pool thresholds, timeouts and
session budgets are unchanged. Carrier regressions require physical count eight,
logical load six and reuse of the same connection before the remote sends EOF.
Tracing overhead and separate TLS controls cannot establish final performance;
some first-request READY waits remain unexplained, and a repaired commit still
requires the full default comparison in both orders with every sample included.

At `969a5e8`, both the [normal-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48806459889)
and [reverse-order](https://github.com/Jeromeliaya/Lantao/actions/runs/48806466157)
workflows completed all 13 reports and 78 cases per order. The earlier resumable
latency/TCP P95 difference converged to 75.57 -> 75.60 ms and 70.30 -> 72.74 ms,
but full metric review still withheld tagging: loss/resumable/TCP P99 medians
increased from 333.72 to 384.10 ms and from 354.88 to 378.24 ms. All six candidate
per-run P99 values exceeded the six baseline values; slow requests also occurred
in the middle and end of each worker's sequence. These samples remain included.
The clean/resumable/QUIC close metric also showed overlapping approximately
2/27 ms modes in both builds; a large percentage difference between three-run
medians alone does not identify a cause.

A [follow-up trace](https://github.com/Jeromeliaya/Lantao/actions/runs/48809761144)
on that same commit confirmed no extra candidate TCP mux pool expansion across
latency and loss. Several late slow requests carried all initial bytes and spent
most of their time waiting for READY, while others still waited after READY.
Tracing did not reproduce the same P99 separation and changes runtime overhead,
so it does not supersede the formal measurements. Code review then found that an
idle writer could flush its first frame separately even when subsequent records
were already queued. The coalescing regression and repair described above address
that specific behavior; its effect on impaired-network performance still requires
fresh full comparisons, without changing packet-loss settings or removing samples.

A [fixed-source direct diagnostic](https://github.com/Jeromeliaya/Lantao/actions/runs/48823814090)
kept the exact `9421c3f` runtime binaries and original workload. Repeated clean QUIC
bulk waits near 41–47 ms occurred while receiving echo, including after the small
workers finished. A subsequent [target-only NODELAY control](https://github.com/Jeromeliaya/Lantao/actions/runs/48829247757)
retained all eight predeclared cases, 640 small requests and 1024 bulk blocks. It
identified a local benchmark-target Nagle/delayed-ACK interaction: in one candidate
block, Echo's last 37136-byte send returned at 275.005 ms, but its tail packet was
held until 315.907 ms, about 6 microseconds after an ACK advanced over the previous
target data. The receiver window was ample. Across the observed complete packet
blocks, 72 such tails occurred with the original target setting and none with
target-only NODELAY. Both builds and both orders exhibited the original pattern.

The benchmark now uses its own Echo subclass with TCP_NODELAY enabled before IO
on each accepted target socket. The shared runtime-smoke Echo and request sockets
retain their original settings. Reports explicitly identify `target-tcp-nodelay-v1`,
including failed initialization. Both builds use the same corrected fixture; all
bulk/request sizes, repetitions, completion rules, budgets and error handling stay
the same. This corrects dependence on a local fixture ACK timer; it is not a runtime
speedup. Do not pool results from the old and corrected fixture.

The diagnostic's application traces are complete. Ten of sixteen bulk captures
have unobserved suffixes despite zero kernel drops; buffered data may not have
drained before tcpdump terminated. Only 921 of 1024 block tails were observable.
Missing tails are not counted as absence of a delay. The NODELAY reverse candidate
also retained two application
waits of about 58 and 32 ms; local request bytes had been sent, but the target had
not yet received the final bytes. No QUIC recovery or scheduler trace establishes
the responsible intermediate stage. One process per diagnostic cell and tracing
costs do not estimate a performance gain.

The original `9421c3f` formal runs remain retained and withheld from admission:
clean/direct/QUIC throughput medians were -20.8% and -11.6% versus baseline, and
loss/direct/TCP completion P95 was about 75/78 ms higher in normal/reverse order.
The fixture correction alone does not clear those concerns. Its final commit must
pass a fresh Release build without publication and both full formal comparison
orders; admission requires substantive review of every metric and retained sample.

Unshaped loopback measurements do not establish WAN performance. The manual
`Performance comparison` GitHub workflow compares a release baseline (default
`v0.1.4`, overridable) with the
checked-out candidate in a fresh network namespace. Only transport packets to or
from `127.0.0.2` enter the netem queue; local SOCKS and echo connections are not
shaped. Scenarios are clean loopback, 25 ms one-way delay/50 Mbit/s, and 50 ms
one-way delay/1% random loss/20 Mbit/s. Direct and resumable modes are measured
separately; each build/carrier/scenario/mode runs three times. Repeat the workflow
with `reverse_order = true` to reverse baseline/candidate order on the same commit.
Treat each process run as an experimental sample; the 80 hosted small requests are
correlated observations from four closed-loop workers, not 80 independent trials.
In the first failed comparison, clean direct QUIC per-run P95 ranged from about
3 ms to 30 ms in both builds, so a median of only three per-run P95 values was
particularly sensitive to which runs landed in each range. Retain per-run ranges
and compare both workflow executions before attributing differences to the code.
Each build/mode invocation starts with a fresh qdisc, removing prior backlog and
counters. Loss scenarios request seed `20261211` (overridable with
`BENCHMARK_NETEM_SEED`); a runner that lacks seed support records the error and
fallback explicitly. Equal seeds do not imply equal packet damage across builds.
Per-invocation before/after counters and seed evidence are retained as artifacts;
they cover warm-up, both carriers and all three repetitions, not individual requests.
Scenario-level counter files contain the final invocation's snapshot. Labels are
metadata, not proof that shaping was enabled; inspect the workflow and counters.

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

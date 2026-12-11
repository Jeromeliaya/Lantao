#!/usr/bin/env bash
# Second bounded discriminator: local TCP ACK/target fixture, frozen runtime.
set -euo pipefail
ROOT="${1:?frozen runtime checkout required}"
HARNESS="${2:?diagnostic harness checkout required}"
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    printf 'Refusing to shape the host network namespace\n' >&2
    exit 1
}
[[ "$(git -C "$ROOT" rev-parse HEAD)" == 9421c3f46da9ab8a80e90703173d079aa2e80266 ]]
[[ "${GITHUB_SHA:?}" == 9421c3f46da9ab8a80e90703173d079aa2e80266 ]]
[[ "${LANTAO_DIAGNOSTIC_HARNESS_COMMIT:?}" == "$(git -C "$HARNESS" rev-parse HEAD)" ]]
REPORTS="$HARNESS/reports"
mkdir -p "$REPORTS"
ip link set lo up
failed=0
capture_pid=''
cleanup() {
    if [[ -n "$capture_pid" ]]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" || true
    fi
}
trap cleanup EXIT
run_one() {
    local build="$1" order="$2" fixture="$3" status=0
    local bins="$ROOT/target/x86_64-unknown-linux-musl/release"
    [[ "$build" != baseline ]] || bins="$HARNESS/baseline/lantao-proxy-linux-x86_64"
    local stem="local-echo-$order-$build-$fixture"
    local extra=()
    if [[ "$fixture" == nodelay ]]; then extra+=(--echo-nodelay); fi
    tc qdisc replace dev lo root handle 1: prio bands 3
    tc qdisc add dev lo parent 1:3 handle 30: netem delay 0ms
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:3
    tc filter add dev lo protocol ip parent 1: prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
    tc -s qdisc show dev lo > "$REPORTS/$stem-before.txt"
    # Buffered binary recording during the workload. Decode headers only after
    # stopping it, avoiding per-packet text/flush overhead in the short transfer.
    # The 128-byte snapshots can include fixture payload prefixes; these local
    # connections carry only generated SOCKS greetings/echo data/trailer, never
    # invitation/config values. The post-run text decoder emits headers only.
    tcpdump -i lo -n -s 128 -B 8192 -w "$REPORTS/$stem-local-tcp.pcap" \
        'tcp and src host 127.0.0.1 and dst host 127.0.0.1' > "$REPORTS/$stem-capture-stdout.txt" 2> "$REPORTS/$stem-capture.txt" &
    capture_pid=$!
    python3 - "$capture_pid" "$REPORTS/$stem-capture.txt" <<'PY'
import os, pathlib, sys, time
pid, path = int(sys.argv[1]), pathlib.Path(sys.argv[2])
deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    os.kill(pid, 0)
    if 'listening on lo' in path.read_text():
        break
    time.sleep(.01)
else:
    raise SystemExit('local TCP capture readiness deadline expired')
PY
    python3 "$HARNESS/scripts/benchmark-runtime.py" --bin-dir "$bins" \
        --transport-ip 127.0.0.2 --runs 1 --carrier quic --bulk-bytes 4194304 \
        --bulk-flows 2 --small-flows 4 --requests 20 --request-bytes 256 \
        --close-mode graceful --trace-requests --trace-bulk --trace-runtime-quiet --trace-echo "${extra[@]}" \
        --network-label "local-echo-ack-v1; clean; direct-quic; order=$order; fixture=$fixture; local-TCP-capture=buffered; transport-only-shaping" \
        --report "$REPORTS/$stem.json" > "$REPORTS/$stem-workload.txt" 2>&1 || status=$?
    tc -s qdisc show dev lo > "$REPORTS/$stem-after.txt"
    kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" || failed=1
    capture_pid=''
    tc qdisc del dev lo root
    python3 - "$REPORTS/$stem-capture.txt" "$REPORTS/$stem-local-tcp.pcap" <<'PY' || failed=1
import pathlib, re, sys
summary = pathlib.Path(sys.argv[1]).read_text()
captured = re.search(r'(\d+) packets captured', summary)
dropped = re.search(r'(\d+) packets dropped by kernel', summary)
assert captured and int(captured[1]) > 0, 'empty local TCP capture'
assert dropped and int(dropped[1]) == 0, 'incomplete local TCP capture: kernel drops'
assert pathlib.Path(sys.argv[2]).stat().st_size > 24, 'empty local TCP pcap'
PY
    tcpdump -r "$REPORTS/$stem-local-tcp.pcap" -n -tt -S > "$REPORTS/$stem-local-tcp.txt" 2> "$REPORTS/$stem-decode.txt" || failed=1
    if (( status != 0 )); then failed=1; fi
    printf '%s status=%s\n' "$stem" "$status"
}
# Exactly eight cases; the fixture toggle is causal evidence only. No request,
# bulk size, timeout, budget, carrier selection or original sample is removed.
for fixture in original nodelay; do
    for order in normal reverse; do
        builds=(baseline candidate)
        [[ "$order" != reverse ]] || builds=(candidate baseline)
        for build in "${builds[@]}"; do
            run_one "$build" "$order" "$fixture"
        done
    done
done
exit "$failed"

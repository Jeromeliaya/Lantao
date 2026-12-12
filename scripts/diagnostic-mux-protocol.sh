#!/usr/bin/env bash
# Four finite metadata companions; no formal admission and no host shaping.
set -euo pipefail
HARNESS="${1:?protocol harness checkout required}"
REPORTS="$HARNESS/protocol-reports"
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    printf 'Refusing to shape host network namespace\n' >&2; exit 1;
}
[[ "${LANTAO_DIAGNOSTIC_HARNESS_COMMIT:?}" == "$(git -C "$HARNESS" rev-parse HEAD)" ]]
[[ -f "$REPORTS/protocol-identities.json" && ! -e "$REPORTS/case-plan.json" ]]
ip link set lo up
python3 - "$REPORTS" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
plan = [dict(order=o, build=b, stem=f'protocol-loss-{o}-{b}')
        for o, builds in [('normal', ('baseline','candidate')), ('reverse', ('candidate','baseline'))]
        for b in builds]
with (root/'case-plan.json').open('x') as out:
    json.dump(dict(protocol='mux-protocol-v1', cases=4, case_plan=plan,
                   limits=['Four instrumented mechanism companions only; never pooled into formal timings',
                           'Derived binaries have new hashes and are not frozen formal binaries',
                           'Equal netem seed is not matched packet damage',
                           'Only decoded TCP header text is produced; no pcap payload artifact']), out, indent=2)
PY
capture_pid=''
cleanup() {
    if [[ -n "$capture_pid" ]]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" || true
    fi
}
trap cleanup EXIT
failed=0
run_one() {
    local build="$1" order="$2" status=0
    local stem="protocol-loss-$order-$build" parent
    parent=dcb360757c3d32cc835a443dbf567620430c1d1e
    [[ "$build" != candidate ]] || parent=a83c0173ba307f6fa1a098be1c3ec268635b3564
    [[ ! -e "$REPORTS/$stem.json" && ! -e "$REPORTS/$stem-protocol" ]]
    mkdir "$REPORTS/$stem-protocol"
    tc qdisc replace dev lo root handle 1: prio bands 3
    printf 'requested_seed=20261211\n' > "$REPORTS/$stem-seed.txt"
    if tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000 seed 20261211 2>> "$REPORTS/$stem-seed.txt"; then
        printf 'seed_supported=true\n' >> "$REPORTS/$stem-seed.txt"
    else
        printf 'seed_supported=false; retrying without explicit seed\n' >> "$REPORTS/$stem-seed.txt"
        tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000
    fi
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:3
    tc filter add dev lo protocol ip parent 1: prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
    tc -s qdisc show dev lo > "$REPORTS/$stem-before.txt"
    # Line-buffered header text only. No -w, no payload-dump option, no raw pcap.
    tcpdump --immediate-mode -l -i lo -n -tt -S -s 128 -B 8192 \
        'tcp and (host 127.0.0.1 or host 127.0.0.2)' \
        > "$REPORTS/$stem-tcp.txt" 2> "$REPORTS/$stem-capture.txt" &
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
    raise SystemExit('Header capture readiness deadline expired')
PY
    env -u RUST_LOG GITHUB_SHA="$parent" LANTAO_PROTOCOL_TRACE_DIR="$REPORTS/$stem-protocol" \
        python3 "$HARNESS/scripts/benchmark-runtime.py" \
        --bin-dir "$REPORTS/derived/$build" --transport-ip 127.0.0.2 --runs 1 --carrier tcp \
        --resumable --bulk-bytes 4194304 --bulk-flows 2 --small-flows 4 --requests 20 --request-bytes 256 \
        --close-mode graceful --trace-requests --trace-bulk --trace-echo --echo-nodelay --trace-runtime-quiet \
        --network-label "mux-protocol-v1; order=$order; parent=$parent; instrumented-derived=true; target-NODELAY=1; transport-only-shaping; requested-seed=20261211" \
        --report "$REPORTS/$stem.json" > "$REPORTS/$stem-workload.txt" 2>&1 || status=$?
    sleep 2
    tc -s qdisc show dev lo > "$REPORTS/$stem-after.txt"
    kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" || failed=1
    capture_pid=''
    tc qdisc del dev lo root
    python3 - "$REPORTS/$stem-capture.txt" "$REPORTS/$stem-tcp.txt" <<'PY' || failed=1
import pathlib, re, sys
summary = pathlib.Path(sys.argv[1]).read_text()
captured = re.search(r'(\d+) packets captured', summary)
dropped = re.search(r'(\d+) packets dropped by kernel', summary)
assert captured and int(captured[1]) > 0, 'empty header capture'
assert dropped and int(dropped[1]) == 0, 'header capture has kernel drops'
assert pathlib.Path(sys.argv[2]).stat().st_size > 0, 'empty decoded headers'
PY
    python3 "$HARNESS/scripts/check-protocol-local-tcp.py" \
        --report "$REPORTS/$stem.json" --packets "$REPORTS/$stem-tcp.txt" \
        --output "$REPORTS/$stem-coverage.json" > "$REPORTS/$stem-coverage.txt" 2>&1 || failed=1
    python3 "$HARNESS/scripts/check-mux-protocol-trace.py" \
        --report "$REPORTS/$stem.json" --trace-dir "$REPORTS/$stem-protocol" \
        --identities "$REPORTS/protocol-identities.json" --build "$build" \
        --coverage "$REPORTS/$stem-coverage.json" \
        --packets "$REPORTS/$stem-tcp.txt" --output "$REPORTS/$stem-protocol-integrity.json" \
        > "$REPORTS/$stem-protocol-integrity.txt" 2>&1 || failed=1
    if (( status != 0 )); then failed=1; fi
    printf '%s workload_exit=%s\n' "$stem" "$status"
}
for order in normal reverse; do
    builds=(baseline candidate)
    [[ "$order" != reverse ]] || builds=(candidate baseline)
    for build in "${builds[@]}"; do run_one "$build" "$order"; done
done
exit "$failed"

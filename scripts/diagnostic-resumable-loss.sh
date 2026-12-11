#!/usr/bin/env bash
# Bounded diagnostic only: frozen release binaries, corrected target fixture.
set -euo pipefail
ROOT="${1:?frozen runtime checkout required}"
HARNESS="${2:?diagnostic harness checkout required}"
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    printf 'Refusing to shape the host network namespace\n' >&2
    exit 1
}
[[ "$(git -C "$ROOT" rev-parse HEAD)" == ebb62f665b785f5dafae2417a361318d0906d386 ]]
[[ "${GITHUB_SHA:?}" == ebb62f665b785f5dafae2417a361318d0906d386 ]]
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
    local build="$1" order="$2" control="$3" repetition="$4" logging="$5" status=0
    local bins="$ROOT/target/x86_64-unknown-linux-musl/release"
    [[ "$build" != baseline ]] || bins="$HARNESS/baseline/lantao-proxy-linux-x86_64"
    local stem="resumable-loss-$order-$build-$control-r$repetition-$logging"
    local extra=()
    [[ "$control" != tls ]] || extra+=(--disable-mux)
    [[ "$logging" != quiet ]] || extra+=(--trace-runtime-quiet)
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
    # Immediate delivery + packet-buffered binary output and fixed postroll repair
    # the old buffered-capture risk. Coverage below, not zero drops, proves local bytes.
    tcpdump --immediate-mode -U -i lo -n -s 128 -B 8192 -w "$REPORTS/$stem-tcp.pcap" \
        'tcp and (host 127.0.0.1 or host 127.0.0.2)' > "$REPORTS/$stem-capture-stdout.txt" 2> "$REPORTS/$stem-capture.txt" &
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
    raise SystemExit('TCP capture readiness deadline expired')
PY
    python3 "$HARNESS/scripts/benchmark-runtime.py" --bin-dir "$bins" \
        --transport-ip 127.0.0.2 --runs 1 --carrier tcp --resumable --bulk-bytes 4194304 \
        --bulk-flows 2 --small-flows 4 --requests 20 --request-bytes 256 \
        --close-mode graceful --trace-requests --trace-bulk --trace-echo --echo-nodelay "${extra[@]}" \
        --network-label "resumable-loss-tcp-v1; order=$order; control=$control; repetition=$repetition; runtime-log=$logging; target-NODELAY=1; transport-only-shaping; counter-prefix=$stem; loss-seed-requested=20261211" \
        --report "$REPORTS/$stem.json" > "$REPORTS/$stem-workload.txt" 2>&1 || status=$?
    # Fixed capture window after all measured work/runtime shutdown; never timed as workload.
    sleep 2
    tc -s qdisc show dev lo > "$REPORTS/$stem-after.txt"
    kill -INT "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" || failed=1
    capture_pid=''
    tc qdisc del dev lo root
    python3 - "$REPORTS/$stem-capture.txt" "$REPORTS/$stem-tcp.pcap" <<'PY' || failed=1
import pathlib, re, sys
summary = pathlib.Path(sys.argv[1]).read_text()
captured = re.search(r'(\d+) packets captured', summary)
dropped = re.search(r'(\d+) packets dropped by kernel', summary)
assert captured and int(captured[1]) > 0, 'empty TCP capture'
assert dropped and int(dropped[1]) == 0, 'incomplete TCP capture: kernel drops'
assert pathlib.Path(sys.argv[2]).stat().st_size > 24, 'empty TCP pcap'
PY
    tcpdump -r "$REPORTS/$stem-tcp.pcap" -n -tt -S > "$REPORTS/$stem-tcp.txt" 2> "$REPORTS/$stem-decode.txt" || failed=1
    python3 "$HARNESS/scripts/check-tcp-capture.py" --report "$REPORTS/$stem.json" \
        --packets "$REPORTS/$stem-tcp.txt" --output "$REPORTS/$stem-coverage.json" \
        > "$REPORTS/$stem-coverage.txt" 2>&1 || failed=1
    if (( status != 0 )); then failed=1; fi
    printf '%s status=%s\n' "$stem" "$status"
}
# 24 quiet timing cases: paired AB/BA, both builds, mux/TLS, three process reps.
for control in mux tls; do
    for order in normal reverse; do
        builds=(baseline candidate)
        [[ "$order" != reverse ]] || builds=(candidate baseline)
        for repetition in 1 2 3; do
            for build in "${builds[@]}"; do
                run_one "$build" "$order" "$control" "$repetition" quiet
            done
        done
    done
done
# Four separate companions expose pool/attach/HELLO/READY events; never pooled.
for order in normal reverse; do
    builds=(baseline candidate)
    [[ "$order" != reverse ]] || builds=(candidate baseline)
    for build in "${builds[@]}"; do
        run_one "$build" "$order" mux 1 debug
    done
done
exit "$failed"

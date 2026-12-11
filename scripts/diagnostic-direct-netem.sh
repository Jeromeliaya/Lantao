#!/usr/bin/env bash
# Diagnostic branch only. Runtime source is frozen separately from this harness.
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
setup_qdisc() {
    local scenario="$1" evidence="$2"
    tc qdisc replace dev lo root handle 1: prio bands 3
    case "$scenario" in
        clean) tc qdisc add dev lo parent 1:3 handle 30: netem delay 0ms ;;
        loss)
            printf 'requested_seed=20261211\n' > "$evidence"
            if tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000 seed 20261211 2>> "$evidence"; then
                printf 'seed_supported=true\n' >> "$evidence"
            else
                printf 'seed_supported=false; retrying without explicit seed\n' >> "$evidence"
                tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000
            fi
            ;;
        *) printf 'Unsupported diagnostic scenario\n' >&2; exit 1 ;;
    esac
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:3
    tc filter add dev lo protocol ip parent 1: prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
}
run_one() {
    local build="$1" scenario="$2" variant="$3" order="$4" repetition="$5" logging="$6"
    local bins="$ROOT/target/x86_64-unknown-linux-musl/release" carrier=quic status=0
    [[ "$build" != baseline ]] || bins="$HARNESS/baseline/lantao-proxy-linux-x86_64"
    local stem="direct-$scenario-$variant-$order-$repetition-$build-$logging"
    local extra=()
    if [[ "$variant" != quic ]]; then carrier=tcp; fi
    if [[ "$variant" == tcp-tls ]]; then extra+=(--disable-mux); fi
    if [[ "$logging" == quiet ]]; then extra+=(--trace-runtime-quiet); fi
    setup_qdisc "$scenario" "$REPORTS/$stem-seed.txt"
    tc -s qdisc show dev lo > "$REPORTS/$stem-before.txt"
    # Capture only the delayed TCP controls. Packet logging would perturb the
    # subsecond clean QUIC transfer and cannot decode QUIC recovery information.
    if [[ "$scenario" == loss ]]; then
        tcpdump -i lo -n -tt -l -S -s 128 'host 127.0.0.2' > "$REPORTS/$stem-packets.txt" 2> "$REPORTS/$stem-capture.txt" &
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
    raise SystemExit('tcpdump readiness deadline expired; retain incomplete evidence')
PY
    else
        printf 'not_collected: avoid perturbing subsecond clean QUIC\n' > "$REPORTS/$stem-capture.txt"
    fi
    python3 "$HARNESS/scripts/benchmark-runtime.py" --bin-dir "$bins" \
        --transport-ip 127.0.0.2 --runs 1 --carrier "$carrier" --bulk-bytes 4194304 \
        --bulk-flows 2 --small-flows 4 --requests 20 --request-bytes 256 \
        --close-mode graceful --trace-requests --trace-bulk "${extra[@]}" \
        --network-label "direct-fixed-source-v1; $scenario; $variant; order=$order; pair=$repetition; runtime-log=$logging; transport-only shaping; loss-seed-requested=20261211" \
        --report "$REPORTS/$stem.json" > "$REPORTS/$stem-workload.txt" 2>&1 || status=$?
    tc -s qdisc show dev lo > "$REPORTS/$stem-after.txt"
    if [[ -n "$capture_pid" ]]; then
        kill -INT "$capture_pid" 2>/dev/null || true
        wait "$capture_pid" || failed=1
        capture_pid=''
        python3 - "$REPORTS/$stem-capture.txt" "$REPORTS/$stem-packets.txt" <<'PY' || failed=1
import pathlib, re, sys
summary = pathlib.Path(sys.argv[1]).read_text()
captured = re.search(r'(\d+) packets captured', summary)
dropped = re.search(r'(\d+) packets dropped by kernel', summary)
assert captured and int(captured[1]) > 0, 'missing/empty TCP capture'
assert dropped and int(dropped[1]) == 0, 'incomplete TCP capture: kernel drops'
assert pathlib.Path(sys.argv[2]).stat().st_size > 0, 'empty TCP metadata file'
PY
    fi
    tc qdisc del dev lo root
    if (( status != 0 )); then failed=1; fi
    printf '%s status=%s\n' "$stem" "$status"
}
# Predeclared finite matrix: 3 variants x 2 orders x 3 fresh process pairs.
# Every invocation retains both 4MiB bulk flows and all 80 small requests.
for variant in quic tcp-mux tcp-tls; do
    scenario=loss
    [[ "$variant" != quic ]] || scenario=clean
    for order in normal reverse; do
        builds=(baseline candidate)
        [[ "$order" != reverse ]] || builds=(candidate baseline)
        for repetition in 1 2 3; do
            for build in "${builds[@]}"; do
                run_one "$build" "$scenario" "$variant" "$order" "$repetition" quiet
            done
        done
    done
done
# Four clean QUIC companion cases expose pool debug events separately. They do
# not replace the quiet timing cases and are never pooled into formal metrics.
for order in normal reverse; do
    builds=(baseline candidate)
    [[ "$order" != reverse ]] || builds=(candidate baseline)
    for build in "${builds[@]}"; do
        run_one "$build" clean quic "$order" 1 debug
    done
done
exit "$failed"

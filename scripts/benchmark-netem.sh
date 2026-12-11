#!/usr/bin/env bash
# Run only in a fresh network namespace (performance.yml creates one).
set -euo pipefail
ROOT="${1:?repository root required}"
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    printf 'Refusing to shape the host network namespace\n' >&2
    exit 1
}
NETEM_SEED="${BENCHMARK_NETEM_SEED:-20261211}"
REVERSE_ORDER="${BENCHMARK_REVERSE_ORDER:-0}"
DIAGNOSTIC="${BENCHMARK_DIAGNOSTIC:-0}"
[[ "$NETEM_SEED" =~ ^[0-9]+$ && "$REVERSE_ORDER" =~ ^[01]$ && "$DIAGNOSTIC" =~ ^[01]$ ]] || {
    printf 'Invalid BENCHMARK_NETEM_SEED, BENCHMARK_REVERSE_ORDER or BENCHMARK_DIAGNOSTIC\n' >&2
    exit 1
}
ip link set lo up
mkdir -p "$ROOT/reports"

# Each invocation gets a new root and netem queue: no prior workload's backlog or
# counters carry over. A fixed seed improves repeatability, but differing packet
# sequences/sizes still mean builds do not receive identical loss events.
setup_qdisc() {
    local scenario="$1" evidence="$2"
    tc qdisc replace dev lo root handle 1: prio bands 3
    case "$scenario" in
        clean) tc qdisc add dev lo parent 1:3 handle 30: netem delay 0ms ;;
        latency) tc qdisc add dev lo parent 1:3 handle 30: netem delay 25ms rate 50mbit limit 20000 ;;
        loss)
            printf 'requested_seed=%s\n' "$NETEM_SEED" > "$evidence"
            if tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000 seed "$NETEM_SEED" 2>> "$evidence"; then
                printf 'seed_supported=true\n' >> "$evidence"
            else
                printf 'seed_supported=false; retrying without explicit seed\n' >> "$evidence"
                tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000
            fi
            ;;
    esac
    # Both directions match the transport address: delay is one-way. Local SOCKS
    # and echo traffic is unaffected, and the runner's host network is untouched.
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:3
    tc filter add dev lo protocol ip parent 1: prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
}

# Preserve counters on workload failure and finish the remaining comparisons.
# The final nonzero exit keeps every failed workload visible to the workflow gate.
failed=0
run_workload() {
    local build="$1" scenario="$2" mode="$3" suffix="$4"
    shift 4
    local bins="$ROOT/target/x86_64-unknown-linux-musl/release" status=0
    [[ "$build" != baseline ]] || bins="$ROOT/baseline/lantao-proxy-linux-x86_64"
    local stem="$build-$scenario-$mode$suffix"
    setup_qdisc "$scenario" "$ROOT/reports/netem-$scenario-$mode-$build$suffix-seed.txt"
    tc -s qdisc show dev lo > "$ROOT/reports/netem-$scenario-$mode-$build$suffix-before.txt"
    python3 "$ROOT/scripts/benchmark-runtime.py" --bin-dir "$bins" \
        --transport-ip 127.0.0.2 --runs 3 --bulk-bytes 4194304 --requests 20 \
        --network-label "$scenario; namespace isolated; transport-only shaping; reverse-order=$REVERSE_ORDER; counter-prefix=netem-$scenario-$mode-$build$suffix; loss-seed-requested=$NETEM_SEED; see benchmark-netem.sh" \
        --report "$ROOT/reports/$stem.json" "$@" || status=$?
    # The scenario-level file is the final invocation's snapshot, not a cumulative
    # scenario counter. Per-invocation before/after files are authoritative.
    tc -s qdisc show dev lo | tee "$ROOT/reports/netem-$scenario-$mode-$build$suffix-after.txt" > "$ROOT/reports/netem-$scenario.txt"
    tc qdisc del dev lo root
    if (( status != 0 )); then failed=1; fi
}

if [[ "$DIAGNOSTIC" == 1 ]]; then
    # These controls preserve every request and the same competing bulk load.
    # They investigate causality and never replace the full release comparison.
    order=(baseline candidate)
    [[ "$REVERSE_ORDER" != 1 ]] || order=(candidate baseline)
    for scenario in latency loss; do
        for variant in tcp-mux tcp-tls quic; do
            carrier=tcp
            extra=()
            [[ "$variant" != quic ]] || carrier=quic
            [[ "$variant" != tcp-tls ]] || extra+=(--disable-mux)
            for build in "${order[@]}"; do
                run_workload "$build" "$scenario" resumable "-trace-$variant" \
                    --resumable --trace-requests --carrier "$carrier" "${extra[@]}"
            done
        done
    done
    exit "$failed"
fi

for scenario in clean latency loss; do
    order=(baseline candidate)
    [[ "$scenario" != latency ]] || order=(candidate baseline)
    if [[ "$REVERSE_ORDER" == 1 ]]; then order=("${order[1]}" "${order[0]}"); fi
    for mode in direct resumable; do
        extra=()
        [[ "$mode" != resumable ]] || extra+=(--resumable)
        for build in "${order[@]}"; do
            run_workload "$build" "$scenario" "$mode" "" "${extra[@]}"
        done
    done
    if [[ "$scenario" == loss ]]; then
        # Keep the original echo-then-close workload as a separate regression.
        # Its unread response tail may fail local IO; terminal sessions must release
        # credits without increasing budgets or hiding request failures.
        run_workload candidate "$scenario" resumable -echo-close --resumable --close-mode echo-close
    fi
done
exit "$failed"

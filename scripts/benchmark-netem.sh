#!/usr/bin/env bash
# Run only in a fresh network namespace (performance.yml creates one).
set -euo pipefail
ROOT="${1:?repository root required}"
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]] || {
    printf 'Refusing to shape the host network namespace\n' >&2
    exit 1
}
ip link set lo up
mkdir -p "$ROOT/reports"
# Scope impairment to the transport endpoint, leaving local SOCKS/echo traffic alone.
# Both directions match this address, so configured delay is one-way.
for scenario in clean latency loss; do
    tc qdisc replace dev lo root handle 1: prio bands 3
    case "$scenario" in
        clean) tc qdisc add dev lo parent 1:3 handle 30: netem delay 0ms ;;
        latency) tc qdisc add dev lo parent 1:3 handle 30: netem delay 25ms rate 50mbit limit 20000 ;;
        loss) tc qdisc add dev lo parent 1:3 handle 30: netem delay 50ms loss 1% rate 20mbit limit 20000 ;;
    esac
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip dst 127.0.0.2/32 flowid 1:3
    tc filter add dev lo protocol ip parent 1: prio 2 u32 match ip src 127.0.0.2/32 flowid 1:3
    # Alternate order by scenario to reduce systematic warm-cache bias.
    order=(baseline candidate)
    [[ "$scenario" != latency ]] || order=(candidate baseline)
    for mode in direct resumable; do
      extra=()
      [[ "$mode" != resumable ]] || extra+=(--resumable)
      for build in "${order[@]}"; do
        bins="$ROOT/target/x86_64-unknown-linux-musl/release"
        [[ "$build" != baseline ]] || bins="$ROOT/baseline/lantao-proxy-linux-x86_64"
        tc -s qdisc show dev lo > "$ROOT/reports/netem-$scenario-$mode-$build-before.txt"
        python3 "$ROOT/scripts/benchmark-runtime.py" --bin-dir "$bins" \
            --transport-ip 127.0.0.2 --runs 3 --bulk-bytes 4194304 --requests 20 \
            "${extra[@]}" \
            --network-label "$scenario; namespace isolated; transport-only shaping; see benchmark-netem.sh" \
            --report "$ROOT/reports/$build-$scenario-$mode.json"
        tc -s qdisc show dev lo > "$ROOT/reports/netem-$scenario-$mode-$build-after.txt"
      done
    done
    tc -s qdisc show dev lo > "$ROOT/reports/netem-$scenario.txt"
    tc qdisc del dev lo root
done

#!/usr/bin/env python3
"""Fixed clean/direct/QUIC crossover; diagnostics never approve a release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import sys

OLD = "ae77d48ea2fab51b960ce1fa5d65839e5a8eb81c"
NEW = "0f77d348af688edafff36ce17b5df2cfbb782144"
# Williams rows balance every treatment in every position and predecessor.
ROWS = [("OO", "NO", "NN", "ON"), ("NO", "ON", "OO", "NN"),
        ("ON", "NN", "NO", "OO"), ("NN", "OO", "ON", "NO")]

def plan():
    rng = random.Random(20261216)
    rows = []
    for _ in range(4):
        order = list(ROWS)
        rng.shuffle(order)
        rows.extend(order)
    return [dict(block=i + 1, position=j + 1, treatment=t)
            for i, row in enumerate(rows) for j, t in enumerate(row)]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--root", type=Path, default=Path.cwd())
    p.add_argument("--plan-only", action="store_true")
    args = p.parse_args()
    cases = plan()
    if args.plan_only:
        print(json.dumps(cases, indent=2))
        return
    assert os.environ.get("GITHUB_ACTIONS") == "true", "hosted Actions only"
    ns = Path("/proc/self/ns/net").readlink()
    assert ns != Path("/proc/1/ns/net").readlink(), "fresh network namespace required"
    root = args.root.resolve()
    reports = root / "reports"
    reports.mkdir(exist_ok=True)
    old = root / "old-target/x86_64-unknown-linux-musl/release"
    new = root / "target/x86_64-unknown-linux-musl/release"
    hashes = {build: {n: digest(d / n) for n in ("lantao-client", "lantao-server")}
              for build, d in (("O", old), ("N", new))}
    assert digest(root / "scripts/benchmark-runtime.py") == digest(root / "old-source/scripts/benchmark-runtime.py")
    combinations = {}
    for t in ("OO", "NO", "ON", "NN"):
        bins = root / "mixed-bins" / t
        bins.mkdir(parents=True, exist_ok=True)
        for index, binary in enumerate(("lantao-client", "lantao-server")):
            (bins / binary).symlink_to((old if t[index] == "O" else new) / binary)
        combinations[t] = bins
    manifest = dict(old_commit=OLD, new_commit=NEW, diagnostic_commit=os.environ["GITHUB_SHA"],
                    run_id=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                    binary_sha256=hashes, benchmark_sha256=digest(root / "scripts/benchmark-runtime.py"),
                    plan=cases, outcomes=[], release_approved=False)
    def save():
        (reports / "crossover-manifest.json").write_text(json.dumps(manifest, indent=2))
    save()
    failed = False
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for case in cases:
        stem = f"block{case['block']:02d}-pos{case['position']}-{case['treatment']}"
        commands = [
            ["tc", "qdisc", "replace", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3"],
            ["tc", "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", "0ms"],
            ["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", "127.0.0.2/32", "flowid", "1:3"],
            ["tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:", "prio", "2", "u32", "match", "ip", "src", "127.0.0.2/32", "flowid", "1:3"]]
        for command in commands:
            subprocess.run(command, check=True)
        try:
            for suffix in ("before",):
                (reports / f"{stem}-{suffix}.txt").write_text(subprocess.check_output(["tc", "-s", "qdisc", "show", "dev", "lo"], text=True))
            command = [sys.executable, str(root / "scripts/benchmark-runtime.py"),
                       "--bin-dir", str(combinations[case["treatment"]]), "--carrier", "quic",
                       "--transport-ip", "127.0.0.2", "--runs", "1", "--bulk-bytes", "4194304", "--requests", "20",
                       "--network-label", "clean; isolated crossover; " + stem,
                       "--report", str(reports / f"{stem}.json")]
            with (reports / f"{stem}.log").open("w") as log:
                process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    code = process.wait(timeout=180)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    code = 124
                    log.write("\nDiagnostic workload exceeded 180 seconds; process group killed\n")
            manifest["outcomes"].append(dict(**case, exit_code=code))
            failed |= code != 0
        finally:
            (reports / f"{stem}-after.txt").write_text(subprocess.check_output(["tc", "-s", "qdisc", "show", "dev", "lo"], text=True))
            subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=True)
            save()
    raise SystemExit(int(failed))

if __name__ == "__main__":
    main()

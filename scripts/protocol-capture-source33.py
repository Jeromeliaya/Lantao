#!/usr/bin/env python3
"""Check decoded-header coverage of every diagnostic target stream; never read pcap."""
import argparse
import json
from pathlib import Path
import re

# Offline correction derived from the hash-pinned smoke-runtime.py TRAILER.
TRAILER_BYTES = 33
MODULUS = 1 << 32
PACKET = re.compile(r"^\d+\.\d+ IP (127\.0\.0\.[12])\.(\d+) > (127\.0\.0\.[12])\.(\d+): Flags \[([^]]+)\], (.*), length (\d+)$")


def validate_report(report):
    """Require the whole fixed workload before claiming all-target coverage."""
    assert report["schema"] == 2 and report["status"] == "passed"
    assert report["case_counts"] == {"planned": 1, "passed": 1, "failed": 0, "not_run": 0}
    assert report["active_case"] is None and report["not_run"] == []
    params, environment = report["parameters"], report["environment"]
    expected = {"runs": 1, "bulk_flows": 2, "bulk_bytes": 4194304, "small_flows": 4,
                "requests": 20, "request_bytes": 256, "carrier": "tcp", "resumable": True,
                "close_mode": "graceful", "trace_requests": True, "trace_bulk": True,
                "trace_echo": True, "echo_nodelay": True, "transport_ip": "127.0.0.2", "runner": [],
                "disable_mux": False, "trace_runtime_quiet": True}
    assert {key: params[key] for key in expected} == expected
    assert environment["workload_commit"] in ("dcb360757c3d32cc835a443dbf567620430c1d1e", "a83c0173ba307f6fa1a098be1c3ec268635b3564")
    assert re.fullmatch(r"[0-9a-f]{40}", environment["diagnostic_harness_commit"])
    assert environment["workflow_run_id"].isdecimal() and environment["workflow_run_attempt"] == "1"
    result, = report["results"]
    assert result["status"] == "passed" and result["carrier"] == "tcp" and result["run"] == 1
    assert result["worker_errors"] == []
    assert result["counts"] == {"small_attempted": 80, "small_echoed": 80, "small_completed": 80,
                                "bulk_attempted": 2, "bulk_completed": 2, "bulk_bytes_echoed": 8388608}
    assert len(result["bulk"]) == 2 and all(b["bytes"] == 4194304 for b in result["bulk"])
    trace = result["request_trace"]
    assert [(r["worker"], r["index"]) for r in trace] == [(w, i) for w in range(4) for i in range(20)]
    assert all(r["status"] == "passed" and r["stage"] == "complete" for r in trace)
    echo = result["echo_trace"]
    assert echo["status"] == "captured" and echo["active_connections"] == 0
    assert not echo["truncated"] and echo["dropped_records"] == 0 and echo["tcp_nodelay_requested"] is True
    connections = echo["connections"]
    assert echo["connections_seen"] == len(connections) == 83, "all 83 target connections required"
    assert sorted(c["index"] for c in connections) == list(range(83))
    warm = [c for c in connections if c["phase"] == "warm-up"]
    work = [c for c in connections if c["phase"] == "workload"]
    assert len(warm) == 1 and warm[0]["recv_bytes"] == 4 and len(work) == 82
    assert sorted(c["recv_bytes"] for c in work) == [256] * 80 + [4194304] * 2
    assert echo["record_limit"] == 20000 and echo["records"] <= 20000
    assert echo["records"] == 83 + sum(len(c["events"]) for c in connections)
    for c in connections:
        assert c["status"] == "passed" and c["stage"] == "complete"
        assert c["tcp_nodelay_before"] == 0 and c["tcp_nodelay_after"] == 1
        assert c["sent_bytes"] == c["recv_bytes"] + TRAILER_BYTES and c["trailer_bytes"] == TRAILER_BYTES
        assert c["start_seconds"] <= c["eof_seconds"] <= c["trailer_start_seconds"] <= c["trailer_done_seconds"] <= c["complete_seconds"]
        assert 1 <= c["upstream_source_port"] <= 65535 and 1 <= c["target_listen_port"] <= 65535
        events = c["events"]
        assert all(e["status"] == "passed" and e["start_seconds"] <= e["done_seconds"] for e in events)
        assert sum(e["bytes"] for e in events if e["operation"] == "recv") == c["recv_bytes"]
        assert sum(e["bytes"] for e in events if e["operation"] == "send") == c["sent_bytes"]
        assert events[-2]["operation"] == "recv" and events[-2]["bytes"] == 0
        assert events[-1]["operation"] == "send" and events[-1]["phase"] == "trailer" and events[-1]["bytes"] == TRAILER_BYTES


def verify(report, text):
    validate_report(report)
    return verify_streams(report, text)


def verify_streams(report, text):
    """Sequence-interval algorithm, also exercised with small synthetic streams."""
    result, = report["results"]
    echo = result["echo_trace"]
    assert echo["status"] == "captured" and not echo["truncated"]
    assert echo["dropped_records"] == 0 and echo["active_connections"] == 0
    connections = echo["connections"]
    pairs = [(c["target_listen_port"], c["upstream_source_port"]) for c in connections]
    assert len(set(pairs)) == len(pairs), "ambiguous reused target tuple"
    streams = {}
    packet_count = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = PACKET.fullmatch(line)
        assert match, f"unparsed TCP header at line {number}: {line}"
        src, sport, dst, dport, flags, body, length = match.groups()
        key = (src, int(sport), dst, int(dport))
        stream = streams.setdefault(key, {"isns": set(), "segments": []})
        packet_count += 1
        if "S" in flags:
            seq = re.search(r"\bseq (\d+)(?=[:, ]|$)", body)
            assert seq, f"SYN without absolute sequence at line {number}"
            stream["isns"].add(int(seq[1]))
        if int(length):
            seq = re.search(r"\bseq (\d+):(\d+)", body)
            assert seq, f"data without absolute sequence range at line {number}"
            first, last = int(seq[1]), int(seq[2])
            assert (last - first) % MODULUS == int(length), f"sequence/length mismatch at line {number}"
            stream["segments"].append((first, int(length)))
    assert packet_count > 0, "empty decoded TCP capture"
    checked = []
    for c in connections:
        target, peer = c["target_listen_port"], c["upstream_source_port"]
        for direction, ports, expected in (
            ("to_target", (peer, target), c["recv_bytes"]),
            ("from_target", (target, peer), c["sent_bytes"]),
        ):
            key = ("127.0.0.1", ports[0], "127.0.0.1", ports[1])
            stream = streams.get(key)
            assert stream and len(stream["isns"]) == 1, f"missing/ambiguous SYN for {key}"
            base = (next(iter(stream["isns"])) + 1) % MODULUS
            intervals = sorted(((first - base) % MODULUS, (first - base) % MODULUS + size)
                               for first, size in stream["segments"])
            cursor = 0
            for first, last in intervals:
                assert first <= cursor, f"capture gap for {key}: {cursor}..{first}"
                assert last <= expected, f"unexpected target bytes for {key}: {last}>{expected}"
                cursor = max(cursor, last)
            assert cursor == expected, f"capture suffix missing for {key}: {cursor}<{expected}"
            checked.append({"connection": c["index"], "direction": direction,
                            "tuple": list(key), "covered_bytes": cursor,
                            "captured_data_segments": len(intervals)})
    return {"status": "complete_local_echo_byte_coverage", "echo_connections": len(connections),
            "directions": len(checked), "decoded_packets": packet_count,
            "checked": checked,
            "limits": ["Checks decoded local target payload sequence coverage, not packet uniqueness or loss rate",
                       "Encrypted transport stream completeness and stage causality require separate analysis",
                       "Does not establish timestamp accuracy or absence of scheduling delay"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--packets", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    value = verify(json.loads(args.report.read_text()), args.packets.read_text())
    with args.output.open("x") as output:
        output.write(json.dumps(value, indent=2) + "\n")
    print(json.dumps({k: v for k, v in value.items() if k != "checked"}))


if __name__ == "__main__":
    main()

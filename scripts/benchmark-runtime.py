#!/usr/bin/env python3
"""Reproducible loopback workload; network impairment must be supplied externally.

Measures request latency while independent bulk flows compete, without claiming
that loopback results represent a WAN. No privileged network changes are made.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import ipaddress
import statistics
import subprocess
import tempfile
import threading
import time

import importlib.util

_spec = importlib.util.spec_from_file_location("smoke_runtime", Path(__file__).with_name("smoke-runtime.py"))
_smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_smoke)
EchoServer, Echo = _smoke.EchoServer, _smoke.Echo
port, wait_listener, receive, stop = _smoke.port, _smoke.wait_listener, _smoke.receive, _smoke.stop


def percentile(samples, percent):
    ordered = sorted(samples)
    if not ordered:
        return None
    position = (len(ordered) - 1) * percent / 100
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def connect_proxy(proxy_port, target_port):
    connection = socket.create_connection(("127.0.0.1", proxy_port), timeout=30)
    try:
        connection.settimeout(30)
        connection.sendall(b"\x05\x01\x00")
        if receive(connection, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS greeting rejected")
        connection.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big"))
        response = receive(connection, 4)
        if response[:2] != b"\x05\x00":
            raise RuntimeError(f"SOCKS connect rejected: {response!r}")
        receive(connection, {1: 6, 4: 18}[response[3]])
        return connection
    except BaseException:
        connection.close()
        raise


def process_sample(process):
    """Linux own-process counters; no claim of whole-system or descendant RSS."""
    try:
        # comm may contain spaces; fields following ')' start at field 3.
        fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        return {"cpu_seconds": (int(fields[11]) + int(fields[12])) / ticks,
                "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE")}
    except (OSError, ValueError, IndexError):
        return None


def run_case(options, carrier, run_index):
    command_prefix = options.runner
    binaries = options.bin_dir.resolve()

    def command(name, *args):
        return [*command_prefix, str(binaries / name), *args]

    def output(name, *args):
        return subprocess.check_output(command(name, *args), text=True, stderr=subprocess.STDOUT, timeout=30).strip()

    with tempfile.TemporaryDirectory(prefix="lantao-benchmark-") as temporary:
        directory = Path(temporary)
        versions = {name: output(name, "--version") for name in ("lantao-server", "lantao-client")}
        server_port, proxy_port = port(), port()
        server_address = options.transport_ip
        output("lantao-server", "setup", "--dir", str(directory / "server"), "--advertise",
               f"{server_address}:{server_port}", "--port", str(server_port), "--allow-private-targets")
        link = output("lantao-server", "link", "--invitation", str(directory / "server/invitation.json"))
        config = directory / "client.toml"
        output("lantao-client", "import", link, "--output", str(config), "--socks", f"127.0.0.1:{proxy_port}")
        text = config.read_text().replace("enable_admin = true", "enable_admin = false")
        text = text.replace("enable_quic = true", "enable_quic = false") if carrier == "tcp" else text.replace("enable_tcp = true", "enable_tcp = false")
        if options.resumable:
            text = text.replace("fast_path = true", "fast_path = false")
        config.write_text(text)
        with (directory / "server.log").open("wb") as server_log, (directory / "client.log").open("wb") as client_log:
            server = subprocess.Popen(command("lantao-server", "run", "--config", str(directory / "server/server.toml")), stdout=server_log, stderr=subprocess.STDOUT)
            client = None
            try:
                wait_listener(server_port, server).close()
                client = subprocess.Popen(command("lantao-client", "run", "--config", str(config)), stdout=client_log, stderr=subprocess.STDOUT)
                wait_listener(proxy_port, client).close()
                with EchoServer(("127.0.0.1", 0), Echo) as target:
                    threading.Thread(target=target.serve_forever, daemon=True).start()
                    target_port = target.server_address[1]
                    try:
                        # Warm transport pools and exclude startup from timed samples.
                        with connect_proxy(proxy_port, target_port) as warm:
                            warm.sendall(b"warm")
                            assert receive(warm, 4) == b"warm"
                        barrier = threading.Barrier(options.bulk_flows + options.small_flows)
                        start_cpu = {"server": process_sample(server), "client": process_sample(client)}
                        samples = []
                        sample_stop = threading.Event()

                        def sample_resources():
                            while not sample_stop.wait(0.02):
                                samples.append({"server": process_sample(server), "client": process_sample(client)})

                        sampler = threading.Thread(target=sample_resources, daemon=True)
                        sampler.start()

                        def bulk():
                            with connect_proxy(proxy_port, target_port) as sock:
                                barrier.wait(timeout=30)
                                began = time.perf_counter()
                                block = b"b" * 65536
                                transferred = 0
                                while transferred < options.bulk_bytes:
                                    data = block[:min(len(block), options.bulk_bytes - transferred)]
                                    sock.sendall(data)
                                    if receive(sock, len(data)) != data:
                                        raise RuntimeError("bulk payload mismatch")
                                    transferred += len(data)
                                return {"bytes": transferred, "seconds": time.perf_counter() - began}

                        def small():
                            # Include per-request proxy connection establishment in latency.
                            barrier.wait(timeout=30)
                            results = []
                            payload = b"s" * options.request_bytes
                            for _ in range(options.requests):
                                began = time.perf_counter()
                                with connect_proxy(proxy_port, target_port) as sock:
                                    sock.sendall(payload)
                                    if receive(sock, len(payload)) != payload:
                                        raise RuntimeError("small payload mismatch")
                                results.append((time.perf_counter() - began) * 1000)
                            return results

                        began = time.perf_counter()
                        try:
                            with concurrent.futures.ThreadPoolExecutor(max_workers=options.bulk_flows + options.small_flows) as executor:
                                bulk_jobs = [executor.submit(bulk) for _ in range(options.bulk_flows)]
                                small_jobs = [executor.submit(small) for _ in range(options.small_flows)]
                                bulk_results = [job.result() for job in bulk_jobs]
                                latency = [value for job in small_jobs for value in job.result()]
                        finally:
                            sample_stop.set()
                            sampler.join(timeout=2)
                        elapsed = time.perf_counter() - began
                        end_cpu = {"server": process_sample(server), "client": process_sample(client)}
                        resources = {}
                        for name in ("server", "client"):
                            valid = [entry[name] for entry in samples if entry[name]]
                            resources[name] = {
                                "sampled_peak_rss_bytes": max((entry["rss_bytes"] for entry in valid), default=None),
                                "cpu_seconds": (end_cpu[name]["cpu_seconds"] - start_cpu[name]["cpu_seconds"])
                                if end_cpu[name] and start_cpu[name] else None,
                            }
                        return {"carrier": carrier, "run": run_index, "versions": versions,
                                "wall_seconds": elapsed, "bulk": bulk_results,
                                "aggregate_bulk_mbps": sum(x["bytes"] for x in bulk_results) * 8 / max(x["seconds"] for x in bulk_results) / 1e6,
                                "small_request_ms": {"count": len(latency), "p50": statistics.median(latency),
                                                     "p95": percentile(latency, 95), "p99": percentile(latency, 99),
                                                     "raw": latency}, "process_resources": resources}
                    finally:
                        target.shutdown()
            except BaseException:
                for path in directory.glob("*.log"):
                    print(path.name, path.read_text(errors="replace")[-8000:], flush=True)
                raise
            finally:
                if client is not None:
                    stop(client)
                stop(server)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--runner", action="append", default=[])
    parser.add_argument("--carrier", choices=("tcp", "quic", "both"), default="both")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--bulk-flows", type=int, default=2)
    parser.add_argument("--bulk-bytes", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--small-flows", type=int, default=4)
    parser.add_argument("--requests", type=int, default=50)
    parser.add_argument("--request-bytes", type=int, default=256)
    parser.add_argument("--resumable", action="store_true", help="Disable direct fast path to exercise application ACK/replay")
    parser.add_argument("--transport-ip", default="127.0.0.1", help="IPv4 loopback alias for externally scoped network shaping")
    parser.add_argument("--network-label", default="loopback-unshaped", help="Describe externally applied netem settings; metadata only")
    parser.add_argument("--report", type=Path, required=True)
    options = parser.parse_args()
    try:
        address = ipaddress.IPv4Address(options.transport_ip)
        if not address.is_loopback:
            raise ValueError("transport address must be IPv4 loopback")
    except ValueError as error:
        parser.error(str(error))
    for name in ("runs", "bulk_flows", "bulk_bytes", "small_flows", "requests", "request_bytes"):
        if getattr(options, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be positive")
    report = {"schema": 1, "environment": {"platform": platform.platform(), "machine": platform.machine(),
              "python": platform.python_version(), "runner": options.runner, "network": options.network_label,
              "workload_commit": os.environ.get("GITHUB_SHA"),
              "binary_sha256": {name: hashlib.sha256((options.bin_dir / name).read_bytes()).hexdigest()
                                for name in ("lantao-server", "lantao-client")}},
              "parameters": {key: str(value) if isinstance(value, Path) else value for key, value in vars(options).items()},
              "limits": ["Loopback unless network impairment is supplied externally", "Bulk uses 64 KiB request/echo blocks",
                         "RSS is sampled every 20 ms; transient peaks and kernel buffers are not included",
                         "No throughput or latency improvement should be inferred from a single run"], "results": []}
    for carrier in (("tcp", "quic") if options.carrier == "both" else (options.carrier,)):
        for index in range(options.runs):
            result = run_case(options, carrier, index + 1)
            report["results"].append(result)
            options.report.write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps({key: value for key, value in result.items() if key != "small_request_ms"} |
                             {"small_request_ms": {key: value for key, value in result["small_request_ms"].items() if key != "raw"}}), flush=True)


if __name__ == "__main__":
    main()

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


class BenchmarkEcho(Echo):
    """Avoid a local Nagle/delayed-ACK timer in both builds' echo target."""
    def handle(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().handle()


class CaseFailure(RuntimeError):
    def __init__(self, error, evidence):
        super().__init__(f"{type(error).__name__}: {error}")
        self.evidence = evidence


def percentile(samples, percent):
    ordered = sorted(samples)
    if not ordered:
        return None
    position = (len(ordered) - 1) * percent / 100
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def distribution(samples):
    return {"count": len(samples), "p50": statistics.median(samples) if samples else None,
            "p95": percentile(samples, 95), "p99": percentile(samples, 99), "raw": samples}


def finish_response(sock, record=None):
    """Time the full close, retaining its last attempted step on trace failures."""
    if record is not None:
        record["close_stage"] = "shutdown"
    began = time.perf_counter()
    sock.shutdown(socket.SHUT_WR)
    if record is not None:
        shutdown = time.perf_counter()
        record.update(shutdown_ms=(shutdown - began) * 1000, close_stage="trailer")
    if receive(sock, len(_smoke.TRAILER)) != _smoke.TRAILER:
        raise RuntimeError("response trailer mismatch")
    if record is not None:
        trailer = time.perf_counter()
        record.update(trailer_ms=(trailer - shutdown) * 1000, close_stage="eof")
    if sock.recv(1) != b"":
        raise RuntimeError("unexpected response after trailer")
    ended = time.perf_counter()
    if record is not None:
        record.update(eof_ms=(ended - trailer) * 1000, close_stage="complete")
    return (ended - began) * 1000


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


def small_requests(options, proxy_port, target_port, worker_index, workload_began, count, trace):
    """Keep every request; optional stage timings diagnose startup competition."""
    echoes, completions, closes = [], [], []
    payload = b"s" * options.request_bytes
    for index in range(options.requests):
        count("small_attempted")
        began = time.perf_counter()
        record = None
        if options.trace_requests:
            record = {"worker": worker_index, "index": index,
                      "start_ms": (began - workload_began) * 1000,
                      "stage": "connect", "status": "running"}
            trace.append(record)
        try:
            with connect_proxy(proxy_port, target_port) as sock:
                if record is not None:
                    connected = time.perf_counter()
                    record.update(connect_ms=(connected - began) * 1000,
                                  proxy_source_port=sock.getsockname()[1], stage="send")
                sock.sendall(payload)
                if record is not None:
                    sent = time.perf_counter()
                    record.update(send_ms=(sent - connected) * 1000, stage="echo")
                if receive(sock, len(payload)) != payload:
                    raise RuntimeError("small payload mismatch")
                echoed = time.perf_counter()
                echoes.append((echoed - began) * 1000)
                if record is not None:
                    record.update(echo_ms=(echoed - sent) * 1000,
                                  echo_total_ms=echoes[-1], stage="close")
                count("small_echoed")
                if options.close_mode == "graceful":
                    closes.append(finish_response(sock, record))
                    if record is not None:
                        record["close_ms"] = closes[-1]
            completions.append((time.perf_counter() - began) * 1000)
            count("small_completed")
            if record is not None:
                record.update(complete_ms=completions[-1], stage="complete", status="passed")
        except Exception as error:
            if record is not None:
                record.update(status="failed", error={"type": type(error).__name__, "message": str(error)})
            raise
    return echoes, completions, closes


def trace_logs(directory, limit=1024 * 1024):
    """Keep initial pool decisions, plus a tail and explicit truncation if bounded."""
    logs = {}
    for path in directory.glob("*.log"):
        data = path.read_bytes()
        truncated = len(data) > limit
        retained = (data[:limit // 2] + b"\n[trace log truncated]\n" + data[-limit // 2:]) if truncated else data
        logs[path.name] = {"text": retained.decode(errors="replace"), "bytes": len(data),
                           "truncated": truncated}
    return logs


def process_sample(process):
    """Linux own-process counters; no claim of whole-system or descendant RSS."""
    try:
        fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        return {"cpu_seconds": (int(fields[11]) + int(fields[12])) / ticks,
                "rss_bytes": int(fields[21]) * os.sysconf("SC_PAGE_SIZE")}
    except (OSError, ValueError, IndexError):
        return None


def run_case(options, carrier, run_index):
    command_prefix = options.runner
    binaries = options.bin_dir.resolve()
    counts = {"small_attempted": 0, "small_echoed": 0, "small_completed": 0,
              "bulk_attempted": 0, "bulk_completed": 0, "bulk_bytes_echoed": 0}
    count_lock = threading.Lock()
    worker_errors = []
    request_trace = []
    bulk_close_trace = {}
    workload_start_unix_ns = None

    def count(name, amount=1):
        with count_lock:
            counts[name] += amount

    def tracked(worker, *args):
        try:
            return worker(*args)
        except Exception as error:
            with count_lock:
                worker_errors.append({"worker": worker.__name__, "type": type(error).__name__, "message": str(error)})
            raise

    def command(name, *args):
        return [*command_prefix, str(binaries / name), *args]

    stage = "initialization"

    def output(name, *args):
        nonlocal stage
        stage = f"{name} {args[0]}"
        try:
            return subprocess.check_output(command(name, *args), text=True, stderr=subprocess.STDOUT, timeout=30).strip()
        except subprocess.CalledProcessError as error:
            # Import arguments contain the invitation; do not serialize the command.
            raise RuntimeError(f"{stage} exited with status {error.returncode}") from None
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{stage} timed out after 30 seconds") from None

    with tempfile.TemporaryDirectory(prefix="lantao-benchmark-") as temporary:
        directory = Path(temporary)
        versions = {}
        server = client = None
        try:
            for name in ("lantao-server", "lantao-client"):
                versions[name] = output(name, "--version")
            server_port, proxy_port = port(), port()
            server_address = options.transport_ip
            output("lantao-server", "setup", "--dir", str(directory / "server"), "--advertise",
                   f"{server_address}:{server_port}", "--port", str(server_port), "--allow-private-targets")
            link = output("lantao-server", "link", "--invitation", str(directory / "server/invitation.json"))
            config = directory / "client.toml"
            output("lantao-client", "import", link, "--output", str(config), "--socks", f"127.0.0.1:{proxy_port}")
            stage = "client configuration"
            text = config.read_text().replace("enable_admin = true", "enable_admin = false")
            text = text.replace("enable_quic = true", "enable_quic = false") if carrier == "tcp" else text.replace("enable_tcp = true", "enable_tcp = false")
            if options.disable_mux:
                text = text.replace("enable_mux = true", "enable_mux = false")
                if "enable_mux = false" not in text:
                    raise RuntimeError("diagnostic TCP mux setting was not applied")
            if options.resumable:
                text = text.replace("fast_path = true", "fast_path = false")
            config.write_text(text)
            with (directory / "server.log").open("wb") as server_log, (directory / "client.log").open("wb") as client_log:
                stage = "server startup"
                server = subprocess.Popen(command("lantao-server", "run", "--config", str(directory / "server/server.toml")), stdout=server_log, stderr=subprocess.STDOUT)
                wait_listener(server_port, server).close()
                stage = "client startup"
                runtime_env = dict(os.environ, RUST_LOG="lantao_proxy::transport=debug,lantao_proxy::client=debug") if options.trace_requests else None
                client = subprocess.Popen(command("lantao-client", "run", "--config", str(config)), stdout=client_log, stderr=subprocess.STDOUT, env=runtime_env)
                wait_listener(proxy_port, client).close()
                with EchoServer(("127.0.0.1", 0), BenchmarkEcho) as target:
                    threading.Thread(target=target.serve_forever, daemon=True).start()
                    target_port = target.server_address[1]
                    try:
                        # Warm-up always completes both halves, outside timed samples.
                        stage = "warm-up"
                        with connect_proxy(proxy_port, target_port) as warm:
                            warm.sendall(b"warm")
                            if receive(warm, 4) != b"warm":
                                raise RuntimeError("warm payload mismatch")
                            finish_response(warm)
                        stage = "workload"
                        barrier = threading.Barrier(options.bulk_flows + options.small_flows)
                        start_cpu = {"server": process_sample(server), "client": process_sample(client)}
                        samples = []
                        sample_stop = threading.Event()

                        def sample_resources():
                            while not sample_stop.wait(0.02):
                                samples.append({"server": process_sample(server), "client": process_sample(client)})

                        sampler = threading.Thread(target=sample_resources, daemon=True)
                        sampler.start()

                        def bulk(worker_index):
                            count("bulk_attempted")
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
                                    count("bulk_bytes_echoed", len(data))
                                seconds = time.perf_counter() - began
                                close_record = None
                                if options.trace_requests and options.close_mode == "graceful":
                                    close_record = {"worker": worker_index}
                                    bulk_close_trace[worker_index] = close_record
                                close_ms = finish_response(sock, close_record) if options.close_mode == "graceful" else None
                            count("bulk_completed")
                            result = {"bytes": transferred, "seconds": seconds, "close_ms": close_ms, **(close_record or {})}
                            if options.trace_requests:
                                result.update(worker=worker_index, start_ms=(began - workload_began) * 1000,
                                              complete_ms=(time.perf_counter() - workload_began) * 1000)
                            return result

                        def small(worker_index):
                            barrier.wait(timeout=30)
                            return small_requests(options, proxy_port, target_port, worker_index,
                                                  workload_began, count, request_trace)

                        workload_start_unix_ns = time.time_ns() if options.trace_requests else None
                        workload_began = began = time.perf_counter()
                        try:
                            with concurrent.futures.ThreadPoolExecutor(max_workers=options.bulk_flows + options.small_flows) as executor:
                                bulk_jobs = [executor.submit(tracked, bulk, index) for index in range(options.bulk_flows)]
                                small_jobs = [executor.submit(tracked, small, index) for index in range(options.small_flows)]
                                bulk_results = [job.result() for job in bulk_jobs]
                                small_results = [job.result() for job in small_jobs]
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
                        return {"status": "passed", "carrier": carrier, "run": run_index, "versions": versions,
                                "wall_seconds": elapsed, "bulk": bulk_results,
                                "aggregate_bulk_mbps": sum(x["bytes"] for x in bulk_results) * 8 / max(x["seconds"] for x in bulk_results) / 1e6,
                                "small_request_ms": distribution([value for result in small_results for value in result[0]]),
                                "small_request_complete_ms": distribution([value for result in small_results for value in result[1]]),
                                "small_close_ms": distribution([value for result in small_results for value in result[2]]),
                                "counts": counts, "worker_errors": worker_errors, "process_resources": resources,
                                "request_trace": sorted(request_trace, key=lambda row: (row["worker"], row["index"])),
                                **({"trace_logs": trace_logs(directory), "workload_start_unix_ns": workload_start_unix_ns}
                                   if options.trace_requests else {})}
                    finally:
                        target.shutdown()
        except Exception as error:
            logs = {path.name: path.read_text(errors="replace")[-8000:] for path in directory.glob("*.log")}
            for name, text in logs.items():
                print(name, text, flush=True)
            raise CaseFailure(error, {"stage": stage, "versions": versions, "counts": counts,
                                      "worker_errors": worker_errors, "logs": logs,
                                      "request_trace": sorted(request_trace, key=lambda row: (row["worker"], row["index"])),
                                      **({"trace_logs": trace_logs(directory), "workload_start_unix_ns": workload_start_unix_ns,
                                          "bulk_close_trace": [bulk_close_trace[i] for i in sorted(bulk_close_trace)]}
                                         if options.trace_requests else {})}) from error
        finally:
            if client is not None:
                stop(client)
            if server is not None:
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
    parser.add_argument("--trace-requests", action="store_true", help="Record every request worker/index/start and connect/send/echo/close timings")
    parser.add_argument("--disable-mux", action="store_true", help="Diagnostic TCP control using separate TLS connections; not the default release workload")
    parser.add_argument("--close-mode", choices=("graceful", "echo-close"), default="graceful",
                        help="Complete SHUT_WR/trailer/EOF (default), or close after echo without reading the response tail")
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
    carriers = ("tcp", "quic") if options.carrier == "both" else (options.carrier,)
    planned = [{"carrier": carrier, "run": index + 1}
               for carrier in carriers for index in range(options.runs)]
    report = {"schema": 2, "status": "running", "environment": {"platform": platform.platform(), "machine": platform.machine(),
               "python": platform.python_version(), "runner": options.runner, "network": options.network_label,
               "workload_commit": os.environ.get("GITHUB_SHA"),
               "workflow_run_id": os.environ.get("GITHUB_RUN_ID"),
               "workflow_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "binary_sha256": {}},
               "parameters": {key: str(value) if isinstance(value, Path) else value for key, value in vars(options).items()},
               "fixture": {"name": "target-tcp-nodelay-v1", "target_echo_tcp_nodelay": True,
                           "request_tcp_nodelay": "system-default"},
               "limits": ["Loopback unless network impairment is supplied externally", "Bulk uses 64 KiB request/echo blocks",
                           "The benchmark target enables TCP_NODELAY for both builds; compare only within this declared fixture",
                          "Request latency ends at echo; graceful completion and close latency are separate",
                          "Workers wait for graceful completion before opening their next connection",
                          "RSS is sampled every 20 ms; transient peaks and kernel buffers are not included",
                          "No throughput or latency improvement should be inferred from a single run"],
               "case_counts": {"planned": len(planned), "passed": 0, "failed": 0, "not_run": len(planned)},
               "active_case": None, "not_run": planned.copy(), "results": []}

    def save_report():
        options.report.write_text(json.dumps(report, indent=2) + "\n")

    # Replace a stale report before reading binaries or starting subprocesses.
    save_report()
    try:
        for name in ("lantao-server", "lantao-client"):
            report["environment"]["binary_sha256"][name] = hashlib.sha256((options.bin_dir / name).read_bytes()).hexdigest()
    except Exception as error:
        report["status"] = "failed"
        report["initialization_error"] = {"stage": "binary identity", "binary": name,
                                          "type": type(error).__name__, "message": str(error)}
        save_report()
        raise SystemExit(1) from None
    save_report()

    for case in planned:
        report["active_case"] = case
        report["not_run"].pop(0)
        report["case_counts"]["not_run"] -= 1
        save_report()
        try:
            result = run_case(options, case["carrier"], case["run"])
        except Exception as error:
            result = {"status": "failed", **case,
                      "error": {"type": type(error).__name__, "message": str(error)},
                      **(error.evidence if isinstance(error, CaseFailure) else {})}
            report["status"] = "failed"
        report["results"].append(result)
        report["active_case"] = None
        report["case_counts"][result["status"]] += 1
        save_report()
        summary = {key: value for key, value in result.items()
                   if key not in ("small_request_ms", "small_request_complete_ms", "small_close_ms", "request_trace", "trace_logs", "logs")}
        for name in ("small_request_ms", "small_request_complete_ms", "small_close_ms"):
            if name in result:
                summary[name] = {key: value for key, value in result[name].items() if key != "raw"}
        print(json.dumps(summary), flush=True)
    report["status"] = "failed" if report["case_counts"]["failed"] else "passed"
    save_report()
    if report["status"] == "failed":
        raise SystemExit(1)


if __name__ == "__main__":
    main()

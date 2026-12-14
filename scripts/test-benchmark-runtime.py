#!/usr/bin/env python3
"""Check completion, failure evidence and the namespace runner without real shaping."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location("benchmark_runtime", Path(__file__).with_name("benchmark-runtime.py"))
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


class CompletionTests(unittest.TestCase):
    def response(self, payload):
        client, target = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(target.close)
        client.settimeout(2)
        target.settimeout(2)
        saw_eof = threading.Event()

        def serve():
            if target.recv(1) == b"":
                saw_eof.set()
                target.sendall(payload)
                target.shutdown(socket.SHUT_WR)

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        return client, saw_eof

    def test_completion_waits_for_trailer_after_request_eof(self):
        client, saw_eof = self.response(benchmark._smoke.TRAILER)
        self.assertGreaterEqual(benchmark.finish_response(client), 0)
        self.assertTrue(saw_eof.is_set())

    def test_trace_close_boundaries_and_formal_clock_reads(self):
        for traced in (False, True):
            with self.subTest(traced=traced):
                client, _ = self.response(benchmark._smoke.TRAILER)
                record = {} if traced else None
                with mock.patch.object(benchmark.time, "perf_counter", side_effect=[0, 1, 3, 7] if traced else [0, 7]):
                    self.assertEqual(benchmark.finish_response(client, record), 7000)
                if traced:
                    self.assertEqual(record, {"shutdown_ms": 1000, "trailer_ms": 2000,
                                              "eof_ms": 4000, "close_stage": "complete"})

    def test_truncated_response_is_a_failure(self):
        client, _ = self.response(benchmark._smoke.TRAILER[:-1])
        with self.assertRaisesRegex(AssertionError, "Unexpected EOF"):
            benchmark.finish_response(client)

    def test_extra_response_is_a_failure(self):
        client, _ = self.response(benchmark._smoke.TRAILER + b"extra")
        with self.assertRaisesRegex(RuntimeError, "unexpected response"):
            benchmark.finish_response(client)


class EchoFixtureTests(unittest.TestCase):
    def test_target_nodelay_precedes_io_and_keeps_echo_trailer_and_client_defaults(self):
        observed = []

        class ObservedSocket:
            def __init__(self, connection):
                self.connection = connection

            def __getattr__(self, name):
                return getattr(self.connection, name)

            def recv(self, size):
                observed.append(self.connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
                return self.connection.recv(size)

        class ObservedEcho(benchmark.BenchmarkEcho):
            def setup(self):
                self.request.settimeout(2)
                self.request = ObservedSocket(self.request)

        target = benchmark.EchoServer(("127.0.0.1", 0), ObservedEcho)
        self.addCleanup(target.server_close)
        worker = threading.Thread(target=target.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(target.shutdown)
        with socket.create_connection(target.server_address, timeout=2) as client:
            before = client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
            self.assertEqual(before, 0)
            for payload in (b"b" * 65536, b"tail" * 37):
                client.sendall(payload)
                self.assertEqual(benchmark.receive(client, len(payload)), payload)
            self.assertGreaterEqual(benchmark.finish_response(client), 0)
            self.assertEqual(client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), before)
        self.assertTrue(observed)
        self.assertEqual(set(observed), {1}, "target must disable Nagle before its first recv")

    def test_target_nodelay_failure_is_not_ignored(self):
        handler = benchmark.BenchmarkEcho.__new__(benchmark.BenchmarkEcho)
        handler.request = mock.Mock()
        handler.request.setsockopt.side_effect = OSError("NODELAY refused")
        handler.request.recv.return_value = b""
        with self.assertRaisesRegex(OSError, "NODELAY refused"):
            handler.handle()
        handler.request.recv.assert_not_called()
        handler.request.sendall.assert_not_called()


class ReportTests(unittest.TestCase):
    def binaries(self, directory):
        for name in ("lantao-client", "lantao-server"):
            (directory / name).write_bytes(b"test identity, never executed")

    def arguments(self, directory, runs="1"):
        return ["benchmark-runtime.py", "--bin-dir", str(directory), "--runs", runs,
                "--report", str(directory / "report.json")]

    def test_failure_preserves_counts_and_continues_remaining_runs_and_carrier(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.binaries(directory)
            report = directory / "report.json"
            failure = benchmark.CaseFailure(RuntimeError("request failed"), {
                "counts": {"small_attempted": 3, "small_echoed": 3, "small_completed": 2},
                "worker_errors": [{"worker": "small", "message": "request failed"}],
                "logs": {"client.log": "session buffer budget exhausted"},
            })
            calls = []

            def run_case(options, carrier, index):
                data = json.loads(report.read_text())
                calls.append((carrier, index))
                self.assertEqual(data["active_case"], {"carrier": carrier, "run": index})
                self.assertEqual(len(data["environment"]["binary_sha256"]), 2)
                if len(calls) == 1:
                    self.assertEqual(data["status"], "running")
                    self.assertEqual(data["case_counts"]["not_run"], 3)
                    raise failure
                self.assertEqual(data["status"], "failed")
                self.assertEqual(data["fixture"], {"name": "target-tcp-nodelay-v1", "target_echo_tcp_nodelay": True,
                                                  "request_tcp_nodelay": "system-default"})
                self.assertEqual(data["case_counts"]["not_run"], 4 - len(calls))
                return {"status": "passed", "carrier": carrier, "run": index,
                        "small_request_ms": benchmark.distribution([1]),
                        "small_request_complete_ms": benchmark.distribution([2]),
                        "small_close_ms": benchmark.distribution([1])}

            with mock.patch("sys.argv", self.arguments(directory, "2")), \
                    mock.patch.object(benchmark, "run_case", side_effect=run_case), mock.patch("builtins.print"):
                with self.assertRaises(SystemExit) as raised:
                    benchmark.main()
            self.assertEqual(raised.exception.code, 1)
            self.assertEqual(calls, [("tcp", 1), ("tcp", 2), ("quic", 1), ("quic", 2)])
            data = json.loads(report.read_text())
            self.assertEqual(data["status"], "failed")
            self.assertEqual(data["fixture"], {"name": "target-tcp-nodelay-v1", "target_echo_tcp_nodelay": True,
                                              "request_tcp_nodelay": "system-default"})
            self.assertEqual(data["case_counts"], {"planned": 4, "passed": 3, "failed": 1, "not_run": 0})
            self.assertEqual(data["not_run"], [])
            result = data["results"][0]
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["counts"]["small_completed"], 2)
            self.assertEqual(result["counts"]["small_echoed"], 3)
            self.assertIn("budget exhausted", result["logs"]["client.log"])

    def test_missing_binary_replaces_stale_report_and_records_not_run_cases(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "lantao-server").write_bytes(b"server identity")
            report = directory / "report.json"
            report.write_text('{"status": "passed"}')
            with mock.patch("sys.argv", self.arguments(directory, "3")), \
                    mock.patch.dict(os.environ, {"GITHUB_SHA": "test-head", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2"}), \
                    mock.patch.object(benchmark, "run_case") as run_case:
                with self.assertRaises(SystemExit) as raised:
                    benchmark.main()
            self.assertEqual(raised.exception.code, 1)
            run_case.assert_not_called()
            data = json.loads(report.read_text())
            self.assertEqual(data["status"], "failed")
            self.assertEqual(data["fixture"], {"name": "target-tcp-nodelay-v1", "target_echo_tcp_nodelay": True,
                                              "request_tcp_nodelay": "system-default"})
            self.assertEqual(data["initialization_error"]["type"], "FileNotFoundError")
            self.assertEqual(data["initialization_error"]["binary"], "lantao-client")
            self.assertEqual(data["environment"]["workload_commit"], "test-head")
            self.assertEqual(data["environment"]["workflow_run_id"], "123")
            self.assertEqual(data["environment"]["workflow_run_attempt"], "2")
            self.assertIn("lantao-server", data["environment"]["binary_sha256"])
            self.assertEqual(data["case_counts"], {"planned": 6, "passed": 0, "failed": 0, "not_run": 6})
            self.assertEqual(len(data["not_run"]), 6)
            self.assertEqual(data["results"], [])

    def test_interruption_distinguishes_active_case_from_not_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.binaries(directory)
            with mock.patch("sys.argv", self.arguments(directory, "3")), \
                    mock.patch.object(benchmark, "run_case", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    benchmark.main()
            data = json.loads((directory / "report.json").read_text())
            self.assertEqual(data["status"], "running")
            self.assertEqual(data["active_case"], {"carrier": "tcp", "run": 1})
            self.assertEqual(data["case_counts"], {"planned": 6, "passed": 0, "failed": 0, "not_run": 5})
            self.assertEqual(data["not_run"][0], {"carrier": "tcp", "run": 2})
            self.assertEqual(len(data["environment"]["binary_sha256"]), 2)

    def test_version_startup_failure_keeps_partial_versions_and_zero_counts(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.binaries(directory)

            def version(command, **kwargs):
                if Path(command[0]).name == "lantao-server":
                    return "lantao-server test"
                raise subprocess.CalledProcessError(7, command)

            with mock.patch("sys.argv", self.arguments(directory)), \
                    mock.patch.object(benchmark.subprocess, "check_output", side_effect=version), mock.patch("builtins.print"):
                with self.assertRaises(SystemExit):
                    benchmark.main()
            data = json.loads((directory / "report.json").read_text())
            self.assertEqual(data["case_counts"], {"planned": 2, "passed": 0, "failed": 2, "not_run": 0})
            for result in data["results"]:
                self.assertEqual(result["stage"], "lantao-client --version")
                self.assertEqual(result["versions"], {"lantao-server": "lantao-server test"})
                self.assertEqual(result["counts"]["small_attempted"], 0)
                self.assertEqual(result["counts"]["bulk_bytes_echoed"], 0)
                self.assertIn("exited with status 7", result["error"]["message"])

    def test_import_failure_does_not_serialize_invitation_from_command_or_output(self):
        invitation = "lantao://test-secret-invitation"
        error = subprocess.CalledProcessError(1, ["lantao-client", "import", invitation], output=invitation)
        options = SimpleNamespace(runner=[], bin_dir=Path("."), transport_ip="127.0.0.1", trace_requests=False)
        with mock.patch.object(benchmark.subprocess, "check_output",
                               side_effect=["server test", "client test", "setup", invitation, error]), \
                mock.patch.object(benchmark, "port", return_value=12345):
            with self.assertRaises(benchmark.CaseFailure) as raised:
                benchmark.run_case(options, "tcp", 1)
        self.assertEqual(raised.exception.evidence["stage"], "lantao-client import")
        self.assertNotIn(invitation, str(raised.exception))
        self.assertNotIn(invitation, json.dumps(raised.exception.evidence))


class RequestTraceTests(unittest.TestCase):
    def test_bounded_logs_preserve_startup_and_tail_and_report_truncation(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "client.log").write_bytes(b"startup" + b"x" * 100 + b"tail")
            (directory / "server.log").write_text("short")
            logs = benchmark.trace_logs(directory, limit=40)
            self.assertTrue(logs["client.log"]["truncated"])
            self.assertEqual(logs["client.log"]["bytes"], 111)
            self.assertTrue(logs["client.log"]["text"].startswith("startup"))
            self.assertTrue(logs["client.log"]["text"].endswith("tail"))
            self.assertIn("[trace log truncated]", logs["client.log"]["text"])
            self.assertEqual(logs["server.log"], {"text": "short", "bytes": 5, "truncated": False})

    def run_requests(self, fail_close=False):
        options = SimpleNamespace(request_bytes=3, requests=2, close_mode="graceful", trace_requests=True)
        trace, counts = [], {}
        times = iter([10, 10.02, 10.023, 10.05, 10.08, 10.1, 10.11, 10.112, 10.14, 10.17])
        def count(name):
            counts[name] = counts.get(name, 0) + 1
        with mock.patch.object(benchmark, "connect_proxy") as connect, \
                mock.patch.object(benchmark, "receive", return_value=b"sss"), \
                mock.patch.object(benchmark.time, "perf_counter", side_effect=lambda: next(times)), \
                mock.patch.object(benchmark, "finish_response", side_effect=RuntimeError("trailer failed") if fail_close else None,
                                  return_value=30):
            connect.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 41234)
            if fail_close:
                with self.assertRaisesRegex(RuntimeError, "trailer failed"):
                    benchmark.small_requests(options, 1, 2, 3, 9, count, trace)
                return trace, counts, None
            return trace, counts, benchmark.small_requests(options, 1, 2, 3, 9, count, trace)

    def test_stage_times_cover_every_request_without_changing_distributions(self):
        trace, counts, (echoes, completions, closes) = self.run_requests()
        self.assertEqual(counts, {"small_attempted": 2, "small_echoed": 2, "small_completed": 2})
        self.assertEqual([(row["worker"], row["index"]) for row in trace], [(3, 0), (3, 1)])
        for row, echo, complete, close in zip(trace, echoes, completions, closes):
            self.assertEqual(row["status"], "passed")
            self.assertEqual(row["stage"], "complete")
            self.assertEqual(row["proxy_source_port"], 41234)
            self.assertAlmostEqual(row["connect_ms"] + row["send_ms"] + row["echo_ms"], echo)
            self.assertEqual(row["echo_total_ms"], echo)
            self.assertEqual(row["complete_ms"], complete)
            self.assertEqual(row["close_ms"], close)
        self.assertAlmostEqual(trace[0]["start_ms"], 1000)
        self.assertAlmostEqual(trace[0]["connect_ms"], 20)
        self.assertAlmostEqual(trace[0]["echo_ms"], 27)
        self.assertGreater(trace[1]["start_ms"], trace[0]["start_ms"])

    def test_close_substage_survives_worker_failure(self):
        options = SimpleNamespace(request_bytes=3, requests=1, close_mode="graceful", trace_requests=True)
        for stage, completed in (("shutdown", []), ("trailer", ["shutdown_ms"]),
                                 ("eof", ["shutdown_ms", "trailer_ms"])):
            with self.subTest(stage=stage), mock.patch.object(benchmark, "connect_proxy") as connect:
                sock = connect.return_value.__enter__.return_value
                sock.getsockname.return_value = ("127.0.0.1", 1234)
                if stage == "shutdown":
                    sock.shutdown.side_effect = TimeoutError()
                sock.recv.side_effect = [b"sss", TimeoutError() if stage == "trailer" else benchmark._smoke.TRAILER,
                                         TimeoutError()]
                trace = []
                with self.assertRaises(TimeoutError):
                    benchmark.small_requests(options, 1, 2, 3, 0, mock.Mock(), trace)
                row, = trace
                self.assertEqual((row["status"], row["stage"], row["close_stage"]), ("failed", "close", stage))
                self.assertEqual([k for k in ("shutdown_ms", "trailer_ms", "eof_ms", "close_ms", "complete_ms")
                                  if k in row], completed)

    def test_close_failure_keeps_echo_and_failed_stage_without_retry(self):
        trace, counts, _ = self.run_requests(fail_close=True)
        self.assertEqual(counts, {"small_attempted": 1, "small_echoed": 1})
        self.assertEqual(len(trace), 1)
        self.assertEqual(trace[0]["status"], "failed")
        self.assertEqual(trace[0]["stage"], "close")
        self.assertEqual(trace[0]["error"]["message"], "trailer failed")
        self.assertNotIn("complete_ms", trace[0])


class NamespaceRunnerTests(unittest.TestCase):
    def runner(self, directory, unsupported_seed=False, reverse=False, diagnostic=False):
        binaries = directory / "fake-tools"
        binaries.mkdir()
        scripts = {
            "readlink": 'if [[ "$1" == /proc/self/ns/net ]]; then printf "net:[test]\\n"; else printf "net:[host]\\n"; fi\n',
            "ip": 'printf "ip %s\\n" "$*" >> "$TRACE"\n',
            "tc": '''printf 'tc %s\\n' "$*" >> "$TRACE"
if [[ "$*" == *' seed '* && "$UNSUPPORTED_SEED" == 1 ]]; then
    printf 'test: seed option unsupported\\n' >&2
    exit 2
fi
if [[ "$1" == -s ]]; then printf 'synthetic counters; backlog 0b 0p\\n'; fi
''',
            "python3": '''printf 'python3 %s\\n' "$*" >> "$TRACE"
while (( $# )); do
    if [[ "$1" == --report ]]; then report="$2"; shift 2; else shift; fi
done
printf '{"status":"test stub"}\\n' > "$report"
if [[ "$report" == */baseline-clean-direct.json ]]; then exit 7; fi
''',
        }
        for name, source in scripts.items():
            executable = binaries / name
            executable.write_text("#!/bin/bash\nset -eu\n" + source)
            executable.chmod(0o755)
        environment = dict(os.environ, PATH=f"{binaries}:{os.environ['PATH']}", TRACE=str(directory / "trace.txt"),
                           UNSUPPORTED_SEED=str(int(unsupported_seed)), BENCHMARK_NETEM_SEED="12345",
                           BENCHMARK_REVERSE_ORDER=str(int(reverse)), BENCHMARK_DIAGNOSTIC=str(int(diagnostic)))
        return subprocess.run(["bash", str(Path(__file__).with_name("benchmark-netem.sh")), str(directory)],
                              env=environment, capture_output=True, text=True, timeout=20)

    def test_failed_workload_keeps_counters_and_full_matrix_with_fresh_queues(self):
        for unsupported in (False, True):
            with self.subTest(unsupported_seed=unsupported), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                result = self.runner(directory, unsupported_seed=unsupported)
                self.assertEqual(result.returncode, 1, result.stderr)
                reports = directory / "reports"
                self.assertEqual(len(list(reports.glob("*.json"))), 13)
                self.assertEqual(len(list(reports.glob("*-before.txt"))), 13)
                self.assertEqual(len(list(reports.glob("*-after.txt"))), 13)
                self.assertTrue((reports / "netem-clean-direct-baseline-after.txt").read_text())
                self.assertTrue((reports / "candidate-loss-resumable-echo-close.json").is_file())
                trace = (directory / "trace.txt").read_text().splitlines()
                self.assertEqual(trace.count("tc qdisc replace dev lo root handle 1: prio bands 3"), 13)
                self.assertEqual(trace.count("tc qdisc del dev lo root"), 13)
                active = False
                workload_count = 0
                for line in trace:
                    if line == "tc qdisc replace dev lo root handle 1: prio bands 3":
                        self.assertFalse(active, "prior queue must be deleted before starting another workload")
                        active = True
                    elif line.startswith("python3 "):
                        self.assertTrue(active)
                        self.assertIn("--runs 3", line)
                        workload_count += 1
                    elif line == "tc qdisc del dev lo root":
                        self.assertTrue(active)
                        active = False
                self.assertFalse(active)
                self.assertEqual(workload_count, 13)
                seeds = list(reports.glob("*-seed.txt"))
                self.assertEqual(len(seeds), 5)
                for seed in seeds:
                    evidence = seed.read_text()
                    self.assertIn("requested_seed=12345", evidence)
                    self.assertIn(f"seed_supported={str(not unsupported).lower()}", evidence)
                    if unsupported:
                        self.assertIn("retrying without explicit seed", evidence)

    def test_diagnostic_controls_keep_load_and_have_distinct_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = self.runner(directory, diagnostic=True, reverse=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            reports = directory / "reports"
            self.assertEqual(len(list(reports.glob("*.json"))), 12)
            self.assertEqual(len(list(reports.glob("*-before.txt"))), 12)
            self.assertEqual(len(list(reports.glob("*-after.txt"))), 12)
            calls = [line for line in (directory / "trace.txt").read_text().splitlines() if line.startswith("python3 ")]
            for index, call in enumerate(calls):
                self.assertIn("--runs 3 --bulk-bytes 4194304 --requests 20", call)
                self.assertIn("--resumable --trace-requests --carrier", call)
                self.assertEqual("--disable-mux" in call, "-trace-tcp-tls.json" in call)
                self.assertIn("--carrier quic" if "-trace-quic.json" in call else "--carrier tcp", call)
                self.assertIn("/candidate-" if index % 2 == 0 else "/baseline-", call)

    def test_reverse_order_changes_all_pairs_without_changing_report_names(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = self.runner(directory, reverse=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            calls = [line for line in (directory / "trace.txt").read_text().splitlines() if line.startswith("python3 ")]
            expected = ["candidate-clean-direct", "baseline-clean-direct", "candidate-clean-resumable", "baseline-clean-resumable",
                        "baseline-latency-direct", "candidate-latency-direct", "baseline-latency-resumable", "candidate-latency-resumable",
                        "candidate-loss-direct", "baseline-loss-direct", "candidate-loss-resumable", "baseline-loss-resumable",
                        "candidate-loss-resumable-echo-close"]
            self.assertEqual(len(calls), len(expected))
            for call, stem in zip(calls, expected):
                self.assertIn(f"/reports/{stem}.json", call)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Focused diagnostics tests; no runtime binaries, network shaping, or benchmark runs."""
import contextlib
import errno
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("benchmark_runtime", Path(__file__).with_name("benchmark-runtime.py"))
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


class SocketStub:
    def __init__(self, fail_send=None):
        self.sent_lengths = []
        self.fail_send = fail_send
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.closed = True

    def getsockname(self):
        return ("127.0.0.1", 43210)

    def sendall(self, data):
        self.sent_lengths.append(len(data))
        if len(self.sent_lengths) == self.fail_send:
            raise OSError("injected send failure")


def bulk_options(**changes):
    values = dict(bulk_bytes=65536 + 123, trace_bulk=True, trace_requests=True, close_mode="graceful")
    values.update(changes)
    return SimpleNamespace(**values)


class BulkTraceTests(unittest.TestCase):
    def run_bulk(self, options, sock=None, receive=None, close=None):
        sock = sock or SocketStub()
        trace, counts = [], {}

        def count(name, amount=1):
            counts[name] = counts.get(name, 0) + amount

        clock = mock.Mock(side_effect=itertools.count(10.0, 1.0))
        with mock.patch.object(benchmark, "connect_proxy", return_value=sock), \
                mock.patch.object(benchmark, "receive", side_effect=receive or (lambda connection, size: b"b" * size)), \
                mock.patch.object(benchmark, "finish_response", side_effect=close or (lambda connection: 7.0)) as finish, \
                mock.patch.object(benchmark.time, "perf_counter", clock):
            result = benchmark.bulk_flow(options, 1000, 2000, 3, 10.0,
                                         threading.Barrier(1), count, trace, threading.Lock())
        return result, trace, counts, sock, finish, clock

    def test_blocks_and_seconds_share_the_original_transfer_boundaries(self):
        for size in (65536 + 123, 4 * 1024 * 1024):
            with self.subTest(bulk_bytes=size):
                result, trace, counts, sock, finish, _ = self.run_bulk(bulk_options(bulk_bytes=size))
                row, = trace
                self.assertEqual(row["status"], "passed")
                self.assertEqual(row["proxy_source_port"], 43210)
                self.assertEqual(sum(block["bytes"] for block in row["blocks"]), size)
                self.assertEqual(row["bytes"], result["bytes"])
                self.assertEqual(result["bytes"], counts["bulk_bytes_echoed"])
                self.assertEqual(row["seconds"], result["seconds"])
                self.assertEqual((row["transfer_end_ms"] - row["transfer_start_ms"]) / 1000,
                                 result["seconds"])
                self.assertEqual(row["transfer_start_ms"], result["start_ms"])
                self.assertEqual(row["complete_ms"], result["complete_ms"])
                self.assertEqual([block["index"] for block in row["blocks"]], list(range(len(row["blocks"]))))
                self.assertEqual(sock.sent_lengths, [block["bytes"] for block in row["blocks"]])
                previous = row["transfer_start_ms"]
                for block in row["blocks"]:
                    self.assertLessEqual(previous, block["start_ms"])
                    self.assertLessEqual(block["start_ms"], block["send_done_ms"])
                    self.assertLessEqual(block["send_done_ms"], block["echo_done_ms"])
                    self.assertEqual(block["status"], "passed")
                    previous = block["echo_done_ms"]
                self.assertLessEqual(row["connect_start_ms"], row["connect_done_ms"])
                self.assertLessEqual(row["connect_done_ms"], row["transfer_start_ms"])
                self.assertLessEqual(previous, row["transfer_end_ms"])
                self.assertLessEqual(row["transfer_end_ms"], row["close_start_ms"])
                self.assertLessEqual(row["close_start_ms"], row["close_end_ms"])
                self.assertLessEqual(row["close_end_ms"], row["complete_ms"])
                self.assertEqual(counts["bulk_attempted"], 1)
                self.assertEqual(counts["bulk_completed"], 1)
                self.assertTrue(sock.closed)
                finish.assert_called_once_with(sock)

    def test_no_bulk_trace_preserves_clock_calls_and_result_fields(self):
        result, trace, counts, sock, finish, clock = self.run_bulk(
            bulk_options(trace_bulk=False, trace_requests=False))
        self.assertEqual(trace, [])
        self.assertEqual(set(result), {"bytes", "seconds", "close_ms"})
        self.assertEqual(clock.call_count, 2)  # The original began and seconds samples only.
        self.assertEqual(result["seconds"], 1.0)
        self.assertEqual(result["close_ms"], 7.0)
        self.assertEqual(counts["bulk_completed"], 1)
        finish.assert_called_once_with(sock)

    def test_bulk_trace_alone_does_not_require_request_tracing(self):
        result, trace, _, _, _, _ = self.run_bulk(bulk_options(trace_requests=False))
        self.assertEqual(set(result), {"bytes", "seconds", "close_ms"})
        self.assertEqual(trace[0]["status"], "passed")
        self.assertIsNotNone(trace[0]["complete_ms"])

    def test_failed_blocks_and_close_remain_in_the_live_trace(self):
        for stage in ("send", "echo", "mismatch", "close"):
            with self.subTest(stage=stage):
                trace, counts = [], {}
                sock = SocketStub(fail_send=2 if stage == "send" else None)
                received = 0

                def receive(connection, size):
                    nonlocal received
                    received += 1
                    if received == 2:
                        if stage == "echo":
                            raise OSError("injected echo failure")
                        if stage == "mismatch":
                            return b"x" * size
                    return b"b" * size

                def count(name, amount=1):
                    counts[name] = counts.get(name, 0) + amount

                def close(connection):
                    if stage == "close":
                        raise OSError("injected close failure")
                    return 1.0

                with mock.patch.object(benchmark, "connect_proxy", return_value=sock), \
                        mock.patch.object(benchmark, "receive", side_effect=receive), \
                        mock.patch.object(benchmark, "finish_response", side_effect=close):
                    with self.assertRaises((OSError, RuntimeError)):
                        benchmark.bulk_flow(bulk_options(), 1000, 2000, 0, benchmark.time.perf_counter(),
                                            threading.Barrier(1), count, trace, threading.Lock())
                row, = json.loads(json.dumps(trace))
                expected_stage = "echo" if stage == "mismatch" else stage
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["failed_stage"], expected_stage)
                self.assertIsNotNone(row["failed_ms"])
                self.assertEqual(row["complete_ms"], row["failed_ms"])
                self.assertEqual(len(row["blocks"]), 2)
                self.assertEqual(row["blocks"][0]["status"], "passed")
                self.assertNotIn("bulk_completed", counts)
                self.assertTrue(sock.closed)
                if stage == "close":
                    self.assertTrue(all(block["status"] == "passed" for block in row["blocks"]))
                    self.assertEqual(row["bytes"], 65536 + 123)
                    self.assertIsNotNone(row["seconds"])
                    self.assertIsNone(row["close_end_ms"])
                else:
                    failed = row["blocks"][1]
                    self.assertEqual(failed["status"], "failed")
                    self.assertEqual(failed["failed_stage"], expected_stage)
                    self.assertEqual(row["bytes"], 65536)
                    self.assertEqual(counts["bulk_bytes_echoed"], 65536)
                    self.assertIsNotNone(failed["start_ms"])
                    self.assertIsNone(failed["echo_done_ms"])
                    self.assertEqual(failed["send_done_ms"] is None, stage == "send")

    def test_connect_and_barrier_failures_keep_stage_without_fabricated_blocks(self):
        for stage in ("connect", "barrier"):
            with self.subTest(stage=stage):
                trace = []
                barrier = mock.Mock()
                barrier.wait.side_effect = threading.BrokenBarrierError("injected barrier failure")
                with mock.patch.object(benchmark, "connect_proxy", return_value=SocketStub(),
                                       side_effect=OSError("injected connect failure") if stage == "connect" else None):
                    with self.assertRaises((OSError, threading.BrokenBarrierError)):
                        benchmark.bulk_flow(bulk_options(), 1000, 2000, 0, benchmark.time.perf_counter(),
                                            barrier, lambda *args: None, trace, threading.Lock())
                row, = trace
                self.assertEqual(row["failed_stage"], stage)
                self.assertEqual(row["blocks"], [])
                self.assertEqual(row["bytes"], 0)
                self.assertIsNone(row["seconds"])
                self.assertEqual(row["connect_done_ms"] is None, stage == "connect")


class CpuClockTests(unittest.TestCase):
    def assert_no_cpu_number(self, sample):
        self.assertNotIn("cpu_time_ns", sample)
        self.assertNotIn("clock_resolution_ns", sample)

    def test_unsupported_platform_and_missing_libc_clock_are_explicit(self):
        process = SimpleNamespace(pid=os.getpid())
        with mock.patch.object(benchmark.sys, "platform", "unsupported-test-platform"):
            sample = benchmark.process_cpu_clock(process)
        self.assertEqual(sample["status"], "unsupported")
        self.assert_no_cpu_number(sample)
        with mock.patch.object(benchmark.ctypes, "CDLL", side_effect=OSError("libc unavailable")):
            sample = benchmark.process_cpu_clock(process)
        self.assertEqual(sample["status"], "unsupported")
        self.assertIn("libc unavailable", sample["error"]["message"])
        self.assert_no_cpu_number(sample)

    def test_libc_return_code_is_not_errno_or_a_fake_cpu_reading(self):
        for code, status in ((errno.ENOSYS, "unsupported"), (errno.ESRCH, "error")):
            with self.subTest(code=code):
                library = SimpleNamespace(clock_getcpuclockid=mock.Mock(return_value=code))
                with mock.patch.object(benchmark.ctypes, "CDLL", return_value=library), \
                        mock.patch.object(benchmark.time, "clock_gettime_ns") as read_clock:
                    sample = benchmark.process_cpu_clock(SimpleNamespace(pid=os.getpid()))
                self.assertEqual(sample["status"], status)
                self.assertEqual(sample["error"]["code"], code)
                self.assert_no_cpu_number(sample)
                read_clock.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux child process CPU clock check")
    def test_real_child_clock_includes_cpu_burn_on_a_non_main_thread(self):
        program = """
import sys, threading, time

def burn():
    began = time.thread_time_ns()
    value = 0
    while time.thread_time_ns() - began < 25_000_000:
        value += 1

print('ready', flush=True)
for command in sys.stdin:
    if command.strip() != 'burn':
        break
    worker = threading.Thread(target=burn)
    worker.start()
    worker.join()
    print('done', flush=True)
"""
        child = subprocess.Popen([sys.executable, "-B", "-c", program], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            before = benchmark.process_cpu_clock(child)
            if before["status"] == "unsupported":
                self.skipTest(json.dumps(before))
            self.assertEqual(before["status"], "ok", before)
            child.stdin.write("burn\n")
            child.stdin.flush()
            self.assertEqual(child.stdout.readline().strip(), "done")
            after = benchmark.process_cpu_clock(child)
            self.assertEqual(after["status"], "ok", after)
            delta = after["cpu_time_ns"] - before["cpu_time_ns"]
            self.assertGreaterEqual(delta, 20_000_000)
            self.assertEqual(before["pid"], child.pid)
            self.assertEqual(before["clock_id"], after["clock_id"])
            self.assertGreaterEqual(before["clock_resolution_ns"], 1)
            self.assertIsInstance(before["cpu_time_ns"], int)
            print(json.dumps({"real_child_cpu_clock": "ok", "delta_ns": delta,
                              "clock_resolution_ns": before["clock_resolution_ns"]}))
        finally:
            try:
                child.communicate(input="stop\n", timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.communicate()


class CaseEvidenceTests(unittest.TestCase):
    def test_failed_case_keeps_partial_bulk_and_start_end_cpu_snapshots(self):
        options = bulk_options(runner=[], bin_dir=Path("."), transport_ip="127.0.0.1", disable_mux=False,
                               resumable=False, trace_runtime_quiet=True, bulk_flows=1, small_flows=1,
                               requests=1, request_bytes=256)
        warm, bulk = SocketStub(), SocketStub()
        target = mock.MagicMock()
        target.__enter__.return_value = target
        target.server_address = ("127.0.0.1", 3000)
        processes = [SimpleNamespace(pid=101), SimpleNamespace(pid=102)]
        cpu_samples = [{"status": "ok", "pid": pid, "cpu_time_ns": value, "clock_resolution_ns": 1}
                       for pid, value in ((101, 100), (102, 200), (101, 400), (102, 700))]
        bulk_reads = 0

        def output(command, **kwargs):
            if "import" in command:
                Path(command[command.index("--output") + 1]).write_text(
                    "enable_admin = true\nenable_quic = true\nenable_tcp = true\n")
            return "test-output"

        def receive(sock, size):
            nonlocal bulk_reads
            if sock is warm:
                return b"warm"
            bulk_reads += 1
            if bulk_reads == 2:
                raise OSError("injected case echo failure")
            return b"b" * size

        with mock.patch.object(benchmark.subprocess, "check_output", side_effect=output), \
                mock.patch.object(benchmark.subprocess, "Popen", side_effect=processes), \
                mock.patch.object(benchmark, "port", side_effect=[1000, 2000]), \
                mock.patch.object(benchmark, "wait_listener", return_value=SocketStub()), \
                mock.patch.object(benchmark, "stop"), \
                mock.patch.object(benchmark, "EchoServer", return_value=target), \
                mock.patch.object(benchmark, "connect_proxy", side_effect=[warm, bulk]), \
                mock.patch.object(benchmark, "receive", side_effect=receive), \
                mock.patch.object(benchmark, "finish_response", return_value=1.0), \
                mock.patch.object(benchmark, "process_sample", return_value={"cpu_seconds": 1.0, "rss_bytes": 1}), \
                mock.patch.object(benchmark, "process_cpu_clock", side_effect=cpu_samples) as cpu_clock, \
                mock.patch.object(benchmark, "small_requests", return_value=([1.0], [2.0], [1.0])), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(benchmark.CaseFailure) as caught:
                benchmark.run_case(options, "quic", 1)
        evidence = json.loads(json.dumps(caught.exception.evidence))
        self.assertEqual(evidence["stage"], "workload")
        row, = evidence["bulk_trace"]
        self.assertEqual(row["failed_stage"], "echo")
        self.assertEqual([block["status"] for block in row["blocks"]], ["passed", "failed"])
        self.assertEqual(evidence["counts"]["bulk_bytes_echoed"], 65536)
        self.assertEqual(evidence["counts"]["bulk_completed"], 0)
        self.assertEqual(evidence["process_cpu_clock"]["status"], "captured")
        self.assertEqual(evidence["process_cpu_clock"]["delta_ns"], {"server": 300, "client": 500})
        self.assertEqual(cpu_clock.call_count, 4)
        self.assertEqual(evidence["scheduler_stats"]["status"], "not_collected")
        self.assertIn("trace_logs", evidence)
        self.assertIn("logs", evidence)


class CliDiagnosticTests(unittest.TestCase):
    def test_quiet_does_not_inherit_or_inject_runtime_debug(self):
        with mock.patch.dict(os.environ, {"RUST_LOG": "debug"}):
            quiet = benchmark.runtime_environment(SimpleNamespace(trace_requests=True, trace_runtime_quiet=True))
            verbose = benchmark.runtime_environment(SimpleNamespace(trace_requests=True, trace_runtime_quiet=False))
            ordinary = benchmark.runtime_environment(SimpleNamespace(trace_requests=False, trace_runtime_quiet=False))
            self.assertNotIn("RUST_LOG", quiet)
            self.assertEqual(verbose["RUST_LOG"], "lantao_proxy::transport=debug,lantao_proxy::client=debug")
            self.assertEqual(os.environ["RUST_LOG"], "debug")
            self.assertIsNone(ordinary)

    def test_opt_in_metadata_and_full_json_blocks_are_absent_from_summary(self):
        for diagnostic in (False, True):
            with self.subTest(diagnostic=diagnostic), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                report_path = directory / "report.json"
                for name in ("lantao-server", "lantao-client"):
                    (directory / name).write_bytes(b"unit-test-identity-only")
                args = ["benchmark-runtime.py", "--bin-dir", str(directory), "--report", str(report_path),
                        "--carrier", "quic", "--runs", "1"]
                result = {"status": "passed", "carrier": "quic", "run": 1,
                          "bulk": [{"bytes": 4 * 1024 * 1024, "seconds": 2.0, "close_ms": 1.0}],
                          "small_request_ms": benchmark.distribution([1.0, 2.0, 3.0])}
                if diagnostic:
                    args.extend(["--trace-requests", "--trace-bulk", "--trace-runtime-quiet",
                                 "--bulk-bytes", str(4 * 1024 * 1024), "--requests", "20"])
                    result["bulk_trace"] = [{"worker": 0, "blocks": [{"index": 0, "bytes": 65536}]}]
                stdout = io.StringIO()
                with mock.patch.object(sys, "argv", args), \
                        mock.patch.dict(os.environ, {"LANTAO_DIAGNOSTIC_HARNESS_COMMIT": "test-harness-sha"}), \
                        mock.patch.object(benchmark, "run_case", return_value=result) as run_case, \
                        contextlib.redirect_stdout(stdout):
                    benchmark.main()
                report = json.loads(report_path.read_text())
                options = run_case.call_args.args[0]
                self.assertEqual(report["schema"], 2)
                self.assertEqual(report["status"], "passed")
                self.assertEqual(options.trace_bulk, diagnostic)
                self.assertEqual(options.trace_runtime_quiet, diagnostic)
                self.assertEqual(options.bulk_flows, 2)
                self.assertEqual(options.small_flows, 4)
                self.assertEqual(options.request_bytes, 256)
                self.assertEqual(options.close_mode, "graceful")
                self.assertEqual(options.bulk_bytes, (4 if diagnostic else 16) * 1024 * 1024)
                self.assertEqual(options.requests, 20 if diagnostic else 50)
                summary = json.loads(stdout.getvalue())
                self.assertNotIn("bulk_trace", summary)
                self.assertNotIn("blocks", stdout.getvalue())
                self.assertEqual(report["results"][0]["small_request_ms"]["raw"], [1.0, 2.0, 3.0])
                self.assertNotIn("raw", summary["small_request_ms"])
                if diagnostic:
                    self.assertEqual(report["results"][0]["bulk_trace"], result["bulk_trace"])
                    self.assertEqual(report["environment"]["diagnostic_harness_commit"], "test-harness-sha")
                    self.assertEqual(report["environment"]["diagnostic_protocol"], "direct-fixed-source-v1")
                else:
                    self.assertNotIn("diagnostic_harness_commit", report["environment"])
                    self.assertNotIn("diagnostic_protocol", report["environment"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

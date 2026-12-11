#!/usr/bin/env python3
"""Focused local TCP Echo diagnostics; no Rust runtime, namespace or netem."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("local_echo_benchmark", Path(__file__).with_name("benchmark-runtime.py"))
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


class ObservedSocket:
    """Delegate to real TCP while making fragmentation and failures deterministic."""
    def __init__(self, sock, chunk=None, fail_recv=None, fail_send=None):
        self.sock = sock
        self.chunk, self.fail_recv, self.fail_send = chunk, fail_recv, fail_send
        self.recv_calls = self.send_calls = 0
        self.recv_sizes, self.settings = [], []
        self.receiving = threading.Event()

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def setsockopt(self, *args):
        self.settings.append(args)
        return self.sock.setsockopt(*args)

    def recv(self, size):
        self.recv_calls += 1
        self.recv_sizes.append(size)
        self.receiving.set()
        if self.recv_calls == self.fail_recv:
            raise OSError("injected target recv failure")
        return self.sock.recv(min(size, self.chunk) if self.chunk else size)

    def sendall(self, data):
        self.send_calls += 1
        if self.send_calls == self.fail_send:
            raise OSError("injected target send failure")
        self.sock.sendall(data)


@contextlib.contextmanager
def tcp_echo(trace, **socket_options):
    errors = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        client = socket.create_connection(listener.getsockname(), timeout=5)
        accepted, _ = listener.accept()
        accepted.settimeout(5)
        observed = ObservedSocket(accepted, **socket_options)

        def serve():
            with accepted:
                try:
                    trace.serve(observed)
                except Exception as error:
                    errors.append(error)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield client, observed, errors
        finally:
            client.close()
            thread.join(timeout=6)
            if thread.is_alive():
                raise AssertionError("local Echo unit worker did not finish")


def response_to_eof(sock):
    result = bytearray()
    while data := sock.recv(65536):
        result.extend(data)
    return bytes(result)


class LocalEchoTests(unittest.TestCase):
    def test_real_tcp_bytes_eof_trailer_and_absolute_times(self):
        trace = benchmark.LocalEchoTrace(threading.Lock(), connection_limit=1)
        payload = bytes(range(256)) * 300
        with tcp_echo(trace) as (client, observed, errors):
            source, target = client.getsockname()[1], client.getpeername()[1]
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(response_to_eof(client), payload + benchmark._smoke.TRAILER)
        trace.finish()
        self.assertEqual(errors, [])
        result = trace.output
        self.assertEqual(result["status"], "captured")
        self.assertFalse(result["truncated"])
        self.assertEqual(result["record_limit"], 20000)
        connection, = result["connections"]
        self.assertEqual(connection["phase"], "warm-up")
        self.assertEqual(connection["upstream_source_port"], source)
        self.assertEqual(connection["target_listen_port"], target)
        self.assertEqual(connection["tcp_nodelay_before"], connection["tcp_nodelay_after"])
        self.assertEqual(observed.settings, [])
        self.assertTrue(all(size == 65536 for size in observed.recv_sizes))
        self.assertEqual(connection["recv_bytes"], len(payload))
        self.assertEqual(connection["sent_bytes"], len(payload) + len(benchmark._smoke.TRAILER))
        self.assertEqual(connection["trailer_bytes"], len(benchmark._smoke.TRAILER))
        previous = connection["start_seconds"]
        for event in connection["events"]:
            self.assertEqual(event["status"], "passed")
            self.assertLessEqual(previous, event["start_seconds"])
            self.assertLessEqual(event["start_seconds"], event["done_seconds"])
            previous = event["done_seconds"]
            if event["operation"] == "recv":
                self.assertEqual(event["requested_bytes"], 65536)
                self.assertLessEqual(event["bytes"], 65536)
        self.assertLessEqual(previous, connection["complete_seconds"])
        self.assertEqual(connection["events"][-2]["bytes"], 0)
        self.assertEqual(connection["events"][-1]["phase"], "trailer")
        self.assertLessEqual(connection["eof_seconds"], connection["trailer_start_seconds"])
        self.assertLessEqual(connection["trailer_start_seconds"], connection["trailer_done_seconds"])
        self.assertEqual(result["records"], 1 + len(connection["events"]))

    def test_nodelay_changes_only_explicit_target_socket(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                trace = benchmark.LocalEchoTrace(threading.Lock(), connection_limit=1, nodelay=enabled)
                trace.phase = "workload"
                with tcp_echo(trace) as (client, observed, errors):
                    original = client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
                    client.sendall(b"tiny")
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(response_to_eof(client), b"tiny" + benchmark._smoke.TRAILER)
                    self.assertEqual(client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), original)
                trace.finish()
                self.assertEqual(errors, [])
                row, = trace.output["connections"]
                self.assertEqual(row["phase"], "workload")
                self.assertEqual(row["tcp_nodelay_after"], 1 if enabled else row["tcp_nodelay_before"])
                self.assertEqual(observed.settings, [(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)] if enabled else [])

    def test_fragment_cap_keeps_later_connection_and_terminal_failure(self):
        trace = benchmark.LocalEchoTrace(threading.Lock(), connection_limit=2, record_limit=12)
        payload = b"fragmented" * 8
        with tcp_echo(trace, chunk=1) as (client, _, errors):
            client.sendall(payload)
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(response_to_eof(client), payload + benchmark._smoke.TRAILER)
        self.assertEqual(errors, [])
        trace.phase = "workload"
        with tcp_echo(trace, fail_send=1) as (client, _, errors):
            client.sendall(b"later")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(response_to_eof(client), b"")
        trace.finish()
        result = json.loads(json.dumps(trace.output))
        self.assertEqual(result["records"], 12)
        self.assertTrue(result["truncated"])
        self.assertGreater(result["dropped_records"], 0)
        self.assertEqual(result["connections_seen"], 2)
        first, last = result["connections"]
        self.assertEqual(first["status"], "passed")
        self.assertIsNotNone(first["eof_seconds"])
        self.assertEqual(first["trailer_bytes"], len(benchmark._smoke.TRAILER))
        self.assertEqual(last["status"], "failed")
        self.assertEqual(last["failed_stage"], "send")
        self.assertEqual(last["error"]["message"], "injected target send failure")
        self.assertEqual(last["events"], [])
        self.assertIsNotNone(last["complete_seconds"])
        self.assertEqual(len(errors), 1)
        self.assertEqual(result["records"], len(result["connections"]) + sum(len(c["events"]) for c in result["connections"]))
        with self.assertRaises(ValueError):
            benchmark.LocalEchoTrace(threading.Lock(), connection_limit=1, record_limit=20001)

    def test_partial_snapshot_freezes_pending_recv_before_later_eof(self):
        trace = benchmark.LocalEchoTrace(threading.Lock(), connection_limit=1)
        with tcp_echo(trace) as (client, observed, errors):
            self.assertTrue(observed.receiving.wait(timeout=2))
            # Exercise expiry without spending two seconds in a unit test.
            with mock.patch.object(trace.condition, "wait_for", return_value=False):
                trace.finish()
            frozen = json.loads(json.dumps(trace.output))
            self.assertEqual(frozen["status"], "partial")
            self.assertEqual(frozen["active_connections"], 1)
            row, = frozen["connections"]
            self.assertEqual(row["stage"], "recv")
            self.assertIsNone(row["events"][0]["done_seconds"])
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(response_to_eof(client), benchmark._smoke.TRAILER)
        self.assertEqual(errors, [])
        self.assertEqual(trace.data["connections"][0]["status"], "passed")
        self.assertEqual(trace.output, frozen)

    def test_recv_echo_send_and_trailer_failures_keep_inflight_event(self):
        for settings, phase, expected in (({"fail_recv": 2}, "recv", b"one"),
                                          ({"fail_send": 1}, "send", b""),
                                          ({"fail_send": 2}, "trailer", b"one")):
            with self.subTest(stage=phase):
                trace = benchmark.LocalEchoTrace(threading.Lock(), connection_limit=1)
                with tcp_echo(trace, **settings) as (client, _, errors):
                    client.sendall(b"one")
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(response_to_eof(client), expected)
                trace.finish()
                row, = trace.output["connections"]
                self.assertEqual(len(errors), 1)
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["failed_stage"], phase)
                failed = row["events"][-1]
                self.assertEqual(failed["status"], "failed")
                self.assertIsNone(failed["bytes"])
                self.assertIn("injected target", failed["error"]["message"])
                self.assertLessEqual(failed["start_seconds"], failed["done_seconds"])
                self.assertLessEqual(failed["done_seconds"], row["complete_seconds"])


class CaseAndCliTests(unittest.TestCase):
    def case(self, trace_echo=True, fail=False):
        options = SimpleNamespace(runner=[], bin_dir=Path("."), transport_ip="127.0.0.1", disable_mux=False,
                                  resumable=False, trace_runtime_quiet=True, trace_requests=False, trace_bulk=False,
                                  trace_echo=trace_echo, echo_nodelay=False, bulk_flows=1, bulk_bytes=257,
                                  small_flows=1, requests=1, request_bytes=5, close_mode="graceful")

        def output(command, **kwargs):
            if "import" in command:
                Path(command[command.index("--output") + 1]).write_text(
                    "enable_admin = true\nenable_quic = true\nenable_tcp = true\n")
            return "unit-output"

        def connect(_proxy_port, target_port):
            return socket.create_connection(("127.0.0.1", target_port), timeout=5)

        original_bulk = benchmark.bulk_flow

        def bulk(*args):
            result = original_bulk(*args)
            if fail:
                raise OSError("injected workload failure after echo")
            return result

        with mock.patch.object(benchmark.subprocess, "check_output", side_effect=output), \
                mock.patch.object(benchmark.subprocess, "Popen", return_value=SimpleNamespace(pid=999999999)), \
                mock.patch.object(benchmark, "port", side_effect=[1000, 2000]), \
                mock.patch.object(benchmark, "wait_listener", return_value=SimpleNamespace(close=lambda: None)), \
                mock.patch.object(benchmark, "stop"), \
                mock.patch.object(benchmark, "connect_proxy", side_effect=connect), \
                mock.patch.object(benchmark, "bulk_flow", side_effect=bulk), \
                mock.patch.object(benchmark, "process_sample", return_value={"cpu_seconds": 0.0, "rss_bytes": 1}), \
                mock.patch.object(benchmark, "LocalEchoTrace", wraps=benchmark.LocalEchoTrace) as constructor, \
                contextlib.redirect_stdout(io.StringIO()):
            if fail:
                with self.assertRaises(benchmark.CaseFailure) as caught:
                    benchmark.run_case(options, "quic", 1)
                result = caught.exception.evidence
            else:
                result = benchmark.run_case(options, "quic", 1)
        self.assertEqual(constructor.call_count, int(trace_echo))
        return json.loads(json.dumps(result))

    def test_case_success_failure_and_default_capture_contract(self):
        ordinary = self.case(trace_echo=False)
        self.assertNotIn("echo_trace", ordinary)
        self.assertNotIn("workload_start_monotonic_seconds", ordinary)
        for fail in (False, True):
            with self.subTest(fail=fail):
                result = self.case(fail=fail)
                trace = result["echo_trace"]
                self.assertEqual(trace["status"], "captured")
                self.assertEqual(trace["connections_seen"], 3)
                self.assertEqual(len(trace["connections"]), 3)
                phases = [row["phase"] for row in trace["connections"]]
                self.assertEqual(phases, ["warm-up", "workload", "workload"])
                origin = result["workload_start_monotonic_seconds"]
                self.assertLess(trace["connections"][0]["start_seconds"], origin)
                for row in trace["connections"][1:]:
                    self.assertGreaterEqual(row["start_seconds"], origin)
                    self.assertEqual(row["status"], "passed")
                    self.assertIsNotNone(row["eof_seconds"])
                    self.assertIsNotNone(row["trailer_done_seconds"])
                if fail:
                    self.assertEqual(result["stage"], "workload")
                    self.assertEqual(result["worker_errors"][0]["message"], "injected workload failure after echo")

    def test_cli_opt_in_metadata_default_and_compact_summary(self):
        for traced, nodelay in ((False, False), (True, False), (True, True)):
            with self.subTest(traced=traced, nodelay=nodelay), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                for name in ("lantao-server", "lantao-client"):
                    (directory / name).write_bytes(b"unit-identity-only")
                report_path = directory / "report.json"
                args = ["benchmark-runtime.py", "--bin-dir", str(directory), "--report", str(report_path),
                        "--carrier", "quic", "--runs", "1", "--trace-bulk"]
                if traced:
                    args.append("--trace-echo")
                if nodelay:
                    args.append("--echo-nodelay")
                result = {"status": "passed", "carrier": "quic", "run": 1}
                if traced:
                    result.update(echo_trace={"connections": [{"events": [{"bytes": 17}]}]},
                                  workload_start_monotonic_seconds=1234.5)
                stdout = io.StringIO()
                with mock.patch.object(sys, "argv", args), \
                        mock.patch.object(benchmark, "run_case", return_value=result) as run_case, \
                        contextlib.redirect_stdout(stdout):
                    benchmark.main()
                report = json.loads(report_path.read_text())
                options = run_case.call_args.args[0]
                self.assertEqual(options.trace_echo, traced)
                self.assertEqual(options.echo_nodelay, nodelay)
                self.assertEqual(report["environment"]["diagnostic_protocol"], "direct-fixed-source-v1")
                self.assertNotIn("echo_trace", json.loads(stdout.getvalue()))
                if traced:
                    self.assertEqual(report["environment"]["diagnostic_local_echo_protocol"], "local-echo-ack-v1")
                    self.assertEqual(report["results"][0]["echo_trace"], result["echo_trace"])
                else:
                    self.assertNotIn("diagnostic_local_echo_protocol", report["environment"])

    def test_nodelay_without_trace_is_rejected_before_any_io(self):
        args = ["benchmark-runtime.py", "--bin-dir", ".", "--report", "unused.json", "--echo-nodelay"]
        with mock.patch.object(sys, "argv", args), \
                mock.patch.object(benchmark, "run_case") as run_case, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as caught:
                benchmark.main()
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--echo-nodelay requires --trace-echo", stderr.getvalue())
        run_case.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)

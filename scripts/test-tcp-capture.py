#!/usr/bin/env python3
"""Decoded TCP coverage regressions; synthetic headers only, no runtime or netem."""
import copy
import importlib.util
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("tcp_capture_check", Path(__file__).with_name("check-tcp-capture.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class CaptureCoverageTests(unittest.TestCase):
    def fixture(self):
        report = {"results": [{"echo_trace": {"status": "captured", "truncated": False,
                  "dropped_records": 0, "active_connections": 0, "connections": [
                      {"index": 0, "target_listen_port": 40000, "upstream_source_port": 50000,
                       "recv_bytes": 3, "sent_bytes": 34}]}}]}
        lines = [
            "100.000001 IP 127.0.0.1.50000 > 127.0.0.1.40000: Flags [S], seq 4294967293, win 65495, length 0",
            "100.000002 IP 127.0.0.1.40000 > 127.0.0.1.50000: Flags [S.], seq 4000, ack 4294967294, win 65483, length 0",
            "100.000003 IP 127.0.0.1.50000 > 127.0.0.1.40000: Flags [P.], seq 4294967294:1, ack 4001, win 512, length 3",
            "100.000004 IP 127.0.0.1.40000 > 127.0.0.1.50000: Flags [P.], seq 4001:4004, ack 1, win 512, length 3",
            "100.000005 IP 127.0.0.1.40000 > 127.0.0.1.50000: Flags [FP.], seq 4004:4035, ack 2, win 512, length 31",
            "100.000006 IP 127.0.0.1.50000 > 127.0.0.1.40000: Flags [.], ack 4036, win 512, length 0",
            "100.000007 IP 127.0.0.1.50001 > 127.0.0.2.40001: Flags [S], seq 8000, win 512, length 0",
        ]
        return report, lines

    def test_wrap_fin_and_ack_only_keep_exact_payload_coverage(self):
        report, lines = self.fixture()
        result = check.verify_streams(report, "\n".join(lines))
        self.assertEqual(result["echo_connections"], 1)
        self.assertEqual(result["directions"], 2)
        self.assertEqual([r["covered_bytes"] for r in result["checked"]], [3, 34])

    def test_retransmission_and_overlap_do_not_double_count_bytes(self):
        report, lines = self.fixture()
        lines.extend([lines[2], lines[4].replace("4004:4035", "4003:4035").replace("length 31", "length 32")])
        result = check.verify_streams(report, "\n".join(lines))
        self.assertEqual([r["covered_bytes"] for r in result["checked"]], [3, 34])

    def test_missing_suffix_rejected_even_with_successful_application(self):
        report, lines = self.fixture()
        del lines[4]
        with self.assertRaisesRegex(AssertionError, "capture suffix missing"):
            check.verify_streams(report, "\n".join(lines))

    def test_gap_cannot_be_hidden_by_final_sequence(self):
        report, lines = self.fixture()
        lines[4] = lines[4].replace("4004:4035", "4005:4035").replace("length 31", "length 30")
        with self.assertRaisesRegex(AssertionError, "capture gap"):
            check.verify_streams(report, "\n".join(lines))

    def test_missing_or_ambiguous_syn_rejected(self):
        for ambiguous in (False, True):
            with self.subTest(ambiguous=ambiguous):
                report, lines = self.fixture()
                if ambiguous:
                    lines.append(lines[1].replace("seq 4000", "seq 4001"))
                else:
                    del lines[1]
                with self.assertRaisesRegex(AssertionError, "missing/ambiguous SYN"):
                    check.verify_streams(report, "\n".join(lines))

    def test_malformed_or_truncated_header_and_length_mismatch_rejected(self):
        for change in (lambda line: line.replace("length 3", "length 4"),
                       lambda _: "100.000003 IP 127.0.0.1.50000 > 127.0.0.1.40000: [|tcp]"):
            report, lines = self.fixture()
            lines[2] = change(lines[2])
            with self.assertRaises(AssertionError):
                check.verify_streams(report, "\n".join(lines))

    def test_partial_echo_and_reused_tuple_fail_closed(self):
        report, lines = self.fixture()
        for field, value in (("status", "partial"), ("truncated", True), ("dropped_records", 1), ("active_connections", 1)):
            changed = copy.deepcopy(report)
            changed["results"][0]["echo_trace"][field] = value
            with self.assertRaises(AssertionError):
                check.verify_streams(changed, "\n".join(lines))
        report["results"][0]["echo_trace"]["connections"] *= 2
        with self.assertRaisesRegex(AssertionError, "ambiguous reused target tuple"):
            check.verify_streams(report, "\n".join(lines))


class FixedWorkloadContractTests(unittest.TestCase):
    def report(self):
        connections = []
        for index, size in enumerate([4] + [256] * 80 + [4194304] * 2):
            events = []
            for operation, amount, phase in (("recv", size, "echo"), ("send", size, "echo"),
                                             ("recv", 0, "echo"), ("send", 31, "trailer")):
                events.append({"operation": operation, "bytes": amount, "phase": phase,
                               "status": "passed", "start_seconds": 0.1, "done_seconds": 0.2})
            connections.append({"index": index, "phase": "warm-up" if index == 0 else "workload",
                                "status": "passed", "stage": "complete", "events": events,
                                "recv_bytes": size, "sent_bytes": size + 31, "trailer_bytes": 31,
                                "tcp_nodelay_before": 0, "tcp_nodelay_after": 1,
                                "target_listen_port": 40000, "upstream_source_port": 50000 + index,
                                "start_seconds": 0.0, "eof_seconds": 0.3, "trailer_start_seconds": 0.4,
                                "trailer_done_seconds": 0.5, "complete_seconds": 0.6})
        return {"schema": 2, "status": "passed", "active_case": None, "not_run": [],
                "case_counts": {"planned": 1, "passed": 1, "failed": 0, "not_run": 0},
                "parameters": {"runs": 1, "bulk_flows": 2, "bulk_bytes": 4194304, "small_flows": 4,
                               "requests": 20, "request_bytes": 256, "carrier": "tcp", "resumable": True,
                               "close_mode": "graceful", "trace_requests": True, "trace_bulk": True,
                               "trace_echo": True, "echo_nodelay": True, "transport_ip": "127.0.0.2", "runner": []},
                "environment": {"workload_commit": "ebb62f665b785f5dafae2417a361318d0906d386",
                                "diagnostic_harness_commit": "c" * 40, "workflow_run_id": "123", "workflow_run_attempt": "1"},
                "results": [{"status": "passed", "carrier": "tcp", "run": 1, "worker_errors": [],
                             "counts": {"small_attempted": 80, "small_echoed": 80, "small_completed": 80,
                                        "bulk_attempted": 2, "bulk_completed": 2, "bulk_bytes_echoed": 8388608},
                             "bulk": [{"bytes": 4194304}] * 2,
                             "request_trace": [{"worker": w, "index": i, "status": "passed", "stage": "complete"}
                                               for w in range(4) for i in range(20)],
                             "echo_trace": {"status": "captured", "active_connections": 0, "truncated": False,
                                            "dropped_records": 0, "tcp_nodelay_requested": True, "connections_seen": 83,
                                            "record_limit": 20000, "records": 415, "connections": connections}}]}

    def test_complete_83_connection_contract_accepted(self):
        check.validate_report(self.report())

    def test_empty_or_omitted_connection_cannot_claim_coverage(self):
        for remaining in (0, 82):
            report = self.report()
            report["results"][0]["echo_trace"]["connections"] = report["results"][0]["echo_trace"]["connections"][:remaining]
            with self.assertRaisesRegex(AssertionError, "all 83 target connections required"):
                check.verify(report, "100.0 IP 127.0.0.1.50000 > 127.0.0.1.40000: Flags [S], seq 1, win 1, length 0")

    def test_same_connection_count_with_missing_payload_still_rejected(self):
        for field, value in (("recv_bytes", 255), ("sent_bytes", 286), ("trailer_bytes", 30),
                             ("tcp_nodelay_after", 0), ("status", "failed"), ("index", 0)):
            with self.subTest(field=field):
                report = self.report()
                report["results"][0]["echo_trace"]["connections"][1][field] = value
                with self.assertRaises(AssertionError):
                    check.validate_report(report)

    def test_workload_count_request_trace_and_event_omissions_rejected(self):
        report = self.report()
        report["results"][0]["counts"]["small_completed"] = 79
        with self.assertRaises(AssertionError):
            check.validate_report(report)
        report = self.report()
        report["results"][0]["request_trace"].pop()
        with self.assertRaises(AssertionError):
            check.validate_report(report)
        report = self.report()
        report["results"][0]["echo_trace"]["connections"][1]["events"].pop()
        with self.assertRaises(AssertionError):
            check.validate_report(report)

    def test_wrong_runtime_attempt_and_fixture_rejected(self):
        for section, field, value in (("environment", "workload_commit", "0" * 40),
                                      ("environment", "workflow_run_attempt", "2"),
                                      ("parameters", "echo_nodelay", False),
                                      ("parameters", "resumable", False)):
            report = self.report()
            report[section][field] = value
            with self.assertRaises(AssertionError):
                check.validate_report(report)


if __name__ == "__main__":
    unittest.main(verbosity=2)

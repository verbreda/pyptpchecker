"""Tests for the end-of-capture pass/fail report."""

from __future__ import annotations

import unittest

from pyptpchecker.pcap import DLT_EN10MB
from pyptpchecker.ptp import PTP_FLAG_TWO_STEP, PtpStats
from pyptpchecker.results import FAIL, PASS, SKIP, build_report
from tests.helpers import MASTER, OTHER, ethernet_frame, ptp_payload


def _add(
    stats: PtpStats,
    message_type: int,
    sequence: int,
    ts: float,
    **kwargs,
) -> None:
    stats.add_frame(
        ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=MASTER,
                sequence_id=sequence,
                **kwargs,
            )
        ),
        DLT_EN10MB,
        ts,
    )


class ResultReportTests(unittest.TestCase):
    def test_passing_capture(self) -> None:
        stats = PtpStats()
        _add(stats, 0, 0, 1.0, flags=PTP_FLAG_TWO_STEP)
        _add(stats, 8, 0, 1.001, origin_timestamp_ns=1_000_000_000)
        _add(stats, 0, 1, 1.125, flags=PTP_FLAG_TWO_STEP)
        _add(stats, 8, 1, 1.126, origin_timestamp_ns=1_125_000_000)
        stats.finalize(1.5)

        report = build_report(stats)
        self.assertEqual(report.verdict, PASS)
        self.assertEqual(report.failed, 0)
        self.assertGreater(report.passed, 0)
        self.assertGreater(report.skipped, 0)  # no Pdelay / Announce traffic
        statuses = {
            (group.title, check.name): check.status
            for group in report.groups
            for check in group.checks
        }
        self.assertEqual(statuses[("Sync / Follow_Up", "sequence")], PASS)
        self.assertEqual(
            statuses[("Peer delay", "sequence")], SKIP
        )

    def test_failing_capture_lists_failed_checks(self) -> None:
        stats = PtpStats()
        _add(stats, 0, 0, 1.0, flags=PTP_FLAG_TWO_STEP)
        _add(stats, 8, 0, 1.001, origin_timestamp_ns=1_000_000_000)
        _add(stats, 0, 2, 1.125, flags=PTP_FLAG_TWO_STEP)  # sequence gap
        stats.finalize(1.5)

        report = build_report(stats)
        self.assertEqual(report.verdict, FAIL)
        self.assertGreaterEqual(report.failed, 1)
        failed = {
            (group.title, check.name)
            for group in report.groups
            for check in group.checks
            if check.status == FAIL
        }
        self.assertIn(("Sync / Follow_Up", "sequence"), failed)
        payload = report.as_dict()
        self.assertEqual(payload["verdict"], "fail")
        self.assertTrue(
            any(
                check["status"] == "fail"
                for check in payload["checks"]
            )
        )

    def test_missing_follow_up_fails_two_step_check(self) -> None:
        stats = PtpStats()
        _add(stats, 0, 0, 1.0, flags=PTP_FLAG_TWO_STEP)
        stats.finalize(2.0)

        report = build_report(stats)
        statuses = {
            (group.title, check.name): check.status
            for group in report.groups
            for check in group.checks
        }
        self.assertEqual(
            statuses[("Sync / Follow_Up", "two-step Follow_Up")], FAIL
        )


if __name__ == "__main__":
    unittest.main()


class WarningCheckTests(unittest.TestCase):
    def _add(self, stats, message_type, sequence, ts, **kwargs):
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    message_type,
                    clock_identity=kwargs.pop("clock", MASTER),
                    sequence_id=sequence,
                    **kwargs,
                )
            ),
            DLT_EN10MB,
            ts,
        )

    def _check(self, report, group, name):
        return next(
            check
            for check_group in report.groups
            if check_group.title == group
            for check in check_group.checks
            if check.name == name
        )

    def _announce(self, stats, sequence, ts, clock=MASTER):
        payload = bytearray(
            ptp_payload(
                11,
                clock_identity=clock,
                sequence_id=sequence,
            )
        )
        payload = bytearray(payload.ljust(64, b"\x00"))
        payload[33] = 0  # logMessageInterval = 1 s
        payload[34 + 19 : 34 + 27] = clock
        stats.add_frame(ethernet_frame(bytes(payload)), DLT_EN10MB, ts)

    def test_unmatched_message_is_a_warning_not_a_failure(self):
        stats = PtpStats()
        self._add(
            stats,
            3,  # Pdelay_Resp with no request
            5,
            1.0,
            clock=OTHER,
            requesting_clock_identity=MASTER,
            requesting_port_number=1,
        )
        stats.finalize(2.0)
        report = build_report(stats)
        self.assertEqual(report.verdict, PASS)
        self.assertEqual(report.failed, 0)
        self.assertGreaterEqual(report.warnings, 1)
        check = self._check(report, "Message matching", "unmatched messages")
        self.assertEqual(check.status, "WARN")

    def test_one_step_sync_without_origin_is_a_warning(self):
        stats = PtpStats()
        self._add(stats, 0, 0, 1.0)
        stats.finalize(2.0)
        report = build_report(stats)
        check = self._check(
            report, "Sync / Follow_Up", "flag/timestamp"
        )
        self.assertEqual(check.status, "WARN")
        self.assertEqual(report.verdict, PASS)

    def test_two_step_sync_with_origin_is_a_warning(self):
        stats = PtpStats()
        self._add(
            stats,
            0,
            0,
            1.0,
            flags=0x0200,
            origin_timestamp_ns=1_000_000_000,
        )
        stats.finalize(2.0)
        check = self._check(build_report(stats), "Sync / Follow_Up", "flag/timestamp")
        self.assertEqual(check.status, "WARN")

    def test_follow_up_without_origin_is_a_warning(self):
        stats = PtpStats()
        self._add(stats, 0, 0, 1.0, flags=0x0200)
        self._add(stats, 8, 0, 1.001)
        stats.finalize(2.0)
        check = self._check(build_report(stats), "Sync / Follow_Up", "flag/timestamp")
        self.assertEqual(check.status, "WARN")

    def test_announce_sequence_gap_is_a_warning(self):
        stats = PtpStats()
        self._announce(stats, 0, 1.0)
        self._announce(stats, 2, 2.0)
        stats.finalize(3.0)
        check = self._check(build_report(stats), "Announce", "sequence")
        self.assertEqual(check.status, "WARN")

    def test_missing_announce_coverage_is_a_warning(self):
        stats = PtpStats()
        self._add(stats, 0, 0, 1.0)
        stats.finalize(2.0)
        check = self._check(build_report(stats), "Announce", "coverage")
        self.assertEqual(check.status, "WARN")

    def test_zero_identity_and_reserved_type_are_warnings(self):
        stats = PtpStats()
        self._add(
            stats,
            4,
            0,
            1.0,
            clock=b"\x00" * 8,
            port_number=0,
        )
        stats.finalize(2.0)
        check = self._check(
            build_report(stats), "Message structure", "source identity/types"
        )
        self.assertEqual(check.status, "WARN")
        self.assertGreaterEqual(len(check.errors), 2)

    def test_negative_path_delay_is_a_warning(self):
        stats = PtpStats()
        self._add(stats, 2, 0, 1.0)  # 100 ns round trip
        self._add(
            stats,
            3,
            0,
            1.0000001,
            clock=OTHER,
            port_number=2,
            flags=0x0200,
            requesting_clock_identity=MASTER,
            requesting_port_number=1,
            origin_timestamp_ns=5_000_000_000,
        )
        self._add(
            stats,
            10,
            0,
            1.0000002,
            clock=OTHER,
            port_number=2,
            requesting_clock_identity=MASTER,
            requesting_port_number=1,
            origin_timestamp_ns=5_000_001_000,  # 1 us turnaround
        )
        stats.finalize(2.0)
        check = self._check(
            build_report(stats), "Measurements", "path delay sanity"
        )
        self.assertEqual(check.status, "WARN")
        self.assertIn("negative path delay", check.errors[0])

    def test_implausible_rate_ratio_is_a_warning(self):
        stats = PtpStats()
        for index in range(2):
            self._add(stats, 2, index, 1.0 + index)
            self._add(
                stats,
                3,
                index,
                1.0000001 + index,
                clock=OTHER,
                port_number=2,
                flags=0x0200,
                requesting_clock_identity=MASTER,
                requesting_port_number=1,
                origin_timestamp_ns=5_000_000_000 + index * 100_000_000,
            )
            self._add(
                stats,
                10,
                index,
                1.0000002 + index,
                clock=OTHER,
                port_number=2,
                requesting_clock_identity=MASTER,
                requesting_port_number=1,
                origin_timestamp_ns=5_000_000_200 + index * 100_000_000,
            )
        stats.finalize(3.0)
        check = self._check(
            build_report(stats), "Measurements", "path delay sanity"
        )
        self.assertEqual(check.status, "WARN")
        self.assertTrue(
            any("implausible rate ratio" in error for error in check.errors)
        )

    def test_offset_jump_is_a_warning(self):
        stats = PtpStats()
        base = 10_000_000_000
        for index, jump in enumerate((0, 2_000_000)):
            self._add(
                stats, 0, index, 1.0 + index * 0.125, flags=0x0200
            )
            self._add(
                stats,
                8,
                index,
                1.001 + index * 0.125,
                origin_timestamp_ns=base + jump,
            )
        stats.finalize(2.0)
        check = self._check(
            build_report(stats), "Measurements", "offset stability"
        )
        self.assertEqual(check.status, "WARN")

    def test_report_as_dict_marks_warnings(self):
        stats = PtpStats()
        self._add(stats, 0, 0, 1.0)
        stats.finalize(2.0)
        payload = build_report(stats).as_dict()
        self.assertEqual(payload["verdict"], "pass")
        self.assertGreaterEqual(payload["warnings"], 1)
        self.assertTrue(
            any(check["status"] == "warn" for check in payload["checks"])
        )

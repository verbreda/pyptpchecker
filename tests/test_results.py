"""Tests for the end-of-capture pass/fail report."""

from __future__ import annotations

import unittest

from pyptpchecker.pcap import DLT_EN10MB
from pyptpchecker.ptp import PTP_FLAG_TWO_STEP, PtpStats
from pyptpchecker.results import FAIL, PASS, SKIP, build_report
from tests.helpers import MASTER, ethernet_frame, ptp_payload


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

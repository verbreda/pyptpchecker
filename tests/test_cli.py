"""End-to-end tests of the command line interface."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import List, Tuple
from unittest import mock

from pyptpchecker.cli import main
from pyptpchecker.pcap import DLT_EN10MB, Packet
from pyptpchecker.ptp import format_clock_identity
from tests.helpers import (
    ETHERTYPE_IPV4,
    MASTER,
    OTHER,
    SLAVE,
    ethernet_frame,
    ptp_payload,
    write_pcap,
)


def _run(argv: List[str]) -> Tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)
        self.path = self.directory / "traffic.pcap"

        frames = [
            ethernet_frame(ptp_payload(0, clock_identity=MASTER, sequence_id=0)),
            ethernet_frame(ptp_payload(0, clock_identity=MASTER, sequence_id=1)),
            ethernet_frame(ptp_payload(8, clock_identity=MASTER)),
            ethernet_frame(ptp_payload(11, clock_identity=MASTER)),
            ethernet_frame(ptp_payload(1, clock_identity=SLAVE, sequence_id=0)),
            ethernet_frame(ptp_payload(1, clock_identity=SLAVE, sequence_id=1)),
            ethernet_frame(
                ptp_payload(11, clock_identity=OTHER, domain=1),
                vlan_tags=(100,),
            ),
            ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4),
        ]
        write_pcap(self.path, frames)

    def test_json_output(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["tool"], "pyptpchecker")
        self.assertEqual(data["source"]["kind"], "file")
        self.assertEqual(data["capture"]["frames"], 8)
        self.assertEqual(data["capture"]["ptp_messages"], 7)
        self.assertEqual(data["capture"]["non_ptp_frames"], 1)
        self.assertEqual(data["capture"]["clock_identities"], 3)

        clocks = {entry["clock_identity"]: entry for entry in data["clocks"]}
        master = clocks[format_clock_identity(MASTER)]
        slave = clocks[format_clock_identity(SLAVE)]
        other = clocks[format_clock_identity(OTHER)]

        self.assertEqual(master["totals"]["tx"], 4)
        self.assertEqual(master["totals"]["rx"], 3)
        self.assertEqual(slave["totals"]["tx"], 2)
        self.assertEqual(slave["totals"]["rx"], 5)
        self.assertEqual(other["totals"]["tx"], 1)
        self.assertEqual(other["domains"], [1])

        master_messages = {entry["name"]: entry for entry in master["messages"]}
        self.assertEqual(master_messages["Sync"]["tx"], 2)
        self.assertEqual(master_messages["Sync"]["rx"], 0)
        self.assertEqual(master_messages["Delay_Req"]["tx"], 0)
        self.assertEqual(master_messages["Delay_Req"]["rx"], 2)

    def test_table_output(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("pyptpchecker", stdout)
        self.assertIn("Source:", stdout)
        self.assertIn("Clock identity: " + format_clock_identity(MASTER), stdout)
        self.assertIn("Sync", stdout)
        self.assertIn("Total", stdout)
        self.assertIn("1 non-PTP", stdout)
        self.assertIn("Results: FAIL", stdout)
        self.assertIn("3 clock identities", stdout)

    def test_quiet_output(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path), "--quiet"])
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("Source:", stdout)
        self.assertNotIn("pyptpchecker", stdout)
        self.assertIn("Clock identity:", stdout)

    def test_domain_filter(self) -> None:
        code, stdout, stderr = _run(
            ["-r", str(self.path), "--domain", "1", "--json"]
        )
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["domains_filter"], [1])
        self.assertEqual(data["capture"]["ptp_messages"], 1)
        self.assertEqual(data["capture"]["filtered_domain"], 6)
        self.assertEqual(
            [entry["clock_identity"] for entry in data["clocks"]],
            [format_clock_identity(OTHER)],
        )

    def test_count(self) -> None:
        code, stdout, stderr = _run(
            ["-r", str(self.path), "--count", "3", "--json"]
        )
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["capture"]["ptp_messages"], 3)

    def test_strict_mode(self) -> None:
        clean = self.directory / "strict-clean.pcap"
        write_pcap(
            clean,
            [
                ethernet_frame(
                    ptp_payload(
                        0, clock_identity=MASTER, sequence_id=0
                    )
                )
            ],
        )
        code, stdout, stderr = _run(
            ["-r", str(clean), "--strict", "--json"]
        )
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["result"], "pass")
        self.assertEqual(data["error_count"], 0)

        bad = self.directory / "strict-bad.pcap"
        write_pcap(
            bad,
            [
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=0,
                        transport_specific=0,
                    )
                ),
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=1,
                        transport_specific=1,
                    )
                ),
            ],
            timestamp=1.0,
            step=0.125,
        )
        code, stdout, stderr = _run(
            ["-r", str(bad), "--strict", "--json"]
        )
        self.assertEqual(code, 1)
        data = json.loads(stdout)
        self.assertEqual(data["result"], "fail")
        self.assertGreater(data["error_count"], 0)

    def test_configurable_timing_options(self) -> None:
        path = self.directory / "custom-timing.pcap"
        entries = [
            (
                10.0,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=0,
                        flags=0x0200,
                    )
                ),
            ),
            (
                10.015,
                ethernet_frame(
                    ptp_payload(
                        8,
                        clock_identity=MASTER,
                        sequence_id=0,
                        origin_timestamp_ns=1_000_000_000_000,
                    )
                ),
            ),
            (
                11.0,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=1,
                        flags=0x0200,
                    )
                ),
            ),
            (
                11.015,
                ethernet_frame(
                    ptp_payload(
                        8,
                        clock_identity=MASTER,
                        sequence_id=1,
                        origin_timestamp_ns=1_001_000_000_000,
                    )
                ),
            ),
        ]
        write_pcap(path, entries)

        code, stdout, stderr = _run(
            [
                "-r",
                str(path),
                "--sync-interval",
                "1.0",
                "--no-auto-interval",
                "--tolerance",
                "10",
                "--follow-up-timeout",
                "20",
                "--strict",
                "--json",
            ]
        )
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["result"], "pass")
        self.assertEqual(data["sync_timing"]["errors"], 0)
        self.assertEqual(data["sync_follow_up_time"]["errors"], 0)

    def test_auto_detected_intervals(self) -> None:
        path = self.directory / "auto-interval.pcap"
        entries = []
        for index, ts in enumerate((1.0, 1.25, 1.5)):
            entries.append(
                (
                    ts,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=index,
                            flags=0x0200,
                            log_message_interval=-2,
                        )
                    ),
                )
            )
            entries.append(
                (
                    ts + 0.001,
                    ethernet_frame(
                        ptp_payload(
                            8,
                            clock_identity=MASTER,
                            sequence_id=index,
                            origin_timestamp_ns=int(ts * 1_000_000_000),
                            log_message_interval=-2,
                        )
                    ),
                )
            )
        for index, ts in enumerate((2.0, 2.5, 3.0)):
            entries.append(
                (
                    ts,
                    ethernet_frame(
                        ptp_payload(
                            2,
                            clock_identity=MASTER,
                            sequence_id=index,
                            log_message_interval=-1,
                        )
                    ),
                )
            )
        write_pcap(path, entries)

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("logMessageInterval -2", stdout)
        self.assertIn("logMessageInterval -1", stdout)
        self.assertIn("Sync timing: OK", stdout)
        self.assertIn("Pdelay timing: OK", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(
            data["sync_timing"]["interval_targets"][0]["seconds"], 0.25
        )
        self.assertEqual(
            data["sync_timing"]["interval_targets"][0]["source"],
            "logMessageInterval",
        )
        self.assertEqual(
            data["pdelay_timing"]["interval_targets"][0]["seconds"], 0.5
        )
        self.assertEqual(data["sync_timing"]["errors"], 0)
        self.assertEqual(data["pdelay_timing"]["errors"], 0)

    def test_sync_protocol_error_reporting(self) -> None:
        path = self.directory / "sync-protocol.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=5,
                        flags=0,
                    )
                ),
                ethernet_frame(
                    ptp_payload(
                        8, clock_identity=MASTER, sequence_id=5
                    )
                ),
            ],
            timestamp=1.0,
            step=0.001,
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Sync protocol: FAILED", stdout)
        self.assertIn("unexpected for a one-step Sync", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["sync_protocol"]["errors"], 1)
        self.assertEqual(data["result"], "fail")

        code, stdout, stderr = _run(
            ["-r", str(path), "--strict", "--json"]
        )
        self.assertEqual(code, 1)

    def test_header_field_consistency_reporting(self) -> None:
        path = self.directory / "header-fields.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=0,
                        transport_specific=0,
                    )
                ),
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=1,
                        transport_specific=1,
                    )
                ),
            ],
            timestamp=1.0,
            step=0.125,
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Header fields: FAILED", stdout)
        self.assertIn("majorSdoId: expected 0, got 1", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(
            data["header_fields"],
            {"inconsistent_clocks": 1, "mismatches": 1},
        )
        master = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(MASTER)
        )
        self.assertFalse(master["header_fields"]["consistent"])
        self.assertEqual(
            master["header_fields"]["mismatches"][0]["field"],
            "majorSdoId",
        )

    def test_pdelay_sequence_reporting(self) -> None:
        path = self.directory / "pdelay.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(2, clock_identity=MASTER, sequence_id=7)
                ),
                ethernet_frame(
                    ptp_payload(
                        3,
                        clock_identity=SLAVE,
                        sequence_id=7,
                        requesting_clock_identity=MASTER,
                    )
                ),
                ethernet_frame(
                    ptp_payload(
                        10,
                        clock_identity=SLAVE,
                        sequence_id=7,
                        requesting_clock_identity=MASTER,
                    )
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(
            data["pdelay_sequence"],
            {
                "requests": 1,
                "responses": 1,
                "follow_ups": 1,
                "errors": 0,
                "unmatched_responses": 0,
                "unmatched_follow_ups": 0,
                "unparsed": 0,
            },
        )
        clocks = {entry["clock_identity"]: entry for entry in data["clocks"]}
        master = clocks[format_clock_identity(MASTER)]
        self.assertEqual(master["last_sequence"], {"Pdelay_Req": 7})
        self.assertEqual(
            master["pdelay_sequence"],
            {"requests": 1, "responses": 1, "follow_ups": 1, "errors": []},
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Last TX seq", stdout)
        self.assertIn("Pdelay sequence: OK", stdout)

    def test_pdelay_measurement_reporting(self) -> None:
        path = self.directory / "pdelay-measurements.pcap"
        write_pcap(
            path,
            [
                (
                    1.0,
                    ethernet_frame(
                        ptp_payload(
                            2,
                            clock_identity=MASTER,
                            sequence_id=7,
                            port_number=1,
                        )
                    ),
                ),
                (
                    1.001,
                    ethernet_frame(
                        ptp_payload(
                            3,
                            clock_identity=SLAVE,
                            sequence_id=7,
                            port_number=2,
                            flags=0x0200,
                            requesting_clock_identity=MASTER,
                            requesting_port_number=1,
                            origin_timestamp_ns=5_000_000_000,
                        )
                    ),
                ),
                (
                    1.0011,
                    ethernet_frame(
                        ptp_payload(
                            10,
                            clock_identity=SLAVE,
                            sequence_id=7,
                            port_number=2,
                            requesting_clock_identity=MASTER,
                            requesting_port_number=1,
                            origin_timestamp_ns=5_000_100_000,
                        )
                    ),
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["pdelay_measurements"]["count"], 1)
        self.assertAlmostEqual(
            data["pdelay_measurements"]["last_propagation_delay_ns"],
            450_000.0,
            places=1,
        )
        clocks = {entry["clock_identity"]: entry for entry in data["clocks"]}
        master = clocks[format_clock_identity(MASTER)]
        self.assertEqual(master["pdelay_measurements"]["count"], 1)

        code, stdout, stderr = _run(["-r", str(path), "--show-pdelay"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("propagation delay", stdout)
        self.assertIn("rate ratio", stdout)
        self.assertIn("seq 7", stdout)
        self.assertIn("Pdelay measurements: OK", stdout)
        # The exchange is reported once while parsing, not again in the table.
        self.assertEqual(stdout.count("propagation delay"), 1)

    def test_message_structure_results(self) -> None:
        path = self.directory / "structure.pcap"
        write_pcap(
            path,
            [
                (
                    1.0,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=0,
                            body_length=20,
                            message_length=54,  # Sync must be 44
                        )
                    ),
                ),
                (
                    1.125,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=1,
                            correction_raw=2_000_000_000 * 65536,
                        )
                    ),
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Message structure", stdout)
        self.assertIn("Results: FAIL", stdout)
        self.assertIn("54 != expected 44", stdout)
        self.assertIn("correctionField", stdout)
        self.assertIn("exceeds sanity limit", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["result"], "fail")
        self.assertEqual(data["message_sanity"]["length_errors"], 1)
        self.assertEqual(data["message_sanity"]["correction_errors"], 1)
        checks = {
            (check["group"], check["name"]): check
            for check in data["results"]["checks"]
        }
        self.assertEqual(
            checks[("Message structure", "lengths")]["status"], "fail"
        )
        self.assertEqual(
            checks[("Message structure", "correctionField")]["status"],
            "fail",
        )

    def test_max_correction_option(self) -> None:
        path = self.directory / "correction.pcap"
        write_pcap(
            path,
            [
                (
                    1.0,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=0,
                            correction_raw=2_000 * 65536,  # 2 us
                        )
                    ),
                )
            ],
        )
        code, stdout, stderr = _run(
            ["-r", str(path), "--max-correction", "0.000001"]
        )
        self.assertEqual(code, 0, stderr)
        self.assertIn("exceeds sanity limit", stdout)

    def test_results_are_default(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Results:", stdout)
        self.assertIn("Capture", stdout)
        self.assertIn("Header fields", stdout)

    def test_no_results_restores_summary_line(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path), "--no-results"])
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("Results:", stdout)
        self.assertIn("frames in", stdout)

    def test_debug_diagnostics(self) -> None:
        code, stdout, stderr = _run(["-r", str(self.path), "--debug"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Results:", stdout)
        self.assertIn("Diagnostics", stdout)
        self.assertIn("Per-scope state", stdout)
        self.assertIn("capture:", stdout)
        self.assertIn("counters:", stdout)

        code, stdout, stderr = _run(["-r", str(self.path), "--json", "--debug"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertIn("diagnostics", data)
        self.assertIn("scopes", data["diagnostics"])
        self.assertIn("capture", data["diagnostics"])
        self.assertIn("checks", data["results"])

    def test_warnings_are_reported_without_failing(self) -> None:
        path = self.directory / "warnings.pcap"
        write_pcap(
            path,
            [
                (
                    1.0,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=0,
                            flags=0,
                        )
                    ),
                ),
                (
                    2.0,
                    ethernet_frame(
                        ptp_payload(
                            3,
                            clock_identity=OTHER,
                            sequence_id=5,
                            requesting_clock_identity=MASTER,
                            requesting_port_number=1,
                        )
                    ),
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Results: PASS", stdout)
        self.assertIn("warnings", stdout)
        self.assertIn("WARN", stdout)
        self.assertIn("Warnings:", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["result"], "pass")
        self.assertGreaterEqual(data["results"]["warnings"], 1)
        self.assertTrue(
            any(
                check["status"] == "warn"
                for check in data["results"]["checks"]
            )
        )

    def test_results_report(self) -> None:
        path = self.directory / "results.pcap"
        write_pcap(
            path,
            [
                (
                    1.0,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=7,
                            flags=0x0200,
                        )
                    ),
                ),
                (
                    1.001,
                    ethernet_frame(
                        ptp_payload(
                            8,
                            clock_identity=MASTER,
                            sequence_id=7,
                            origin_timestamp_ns=1_000_000_000,
                        )
                    ),
                ),
                (
                    1.125,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=9,
                            flags=0x0200,
                        )
                    ),
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path), "--results"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Results: FAIL", stdout)
        self.assertIn("Failed:", stdout)
        self.assertIn("Sync / Follow_Up", stdout)
        self.assertIn("frame parsing", stdout)
        self.assertIn("expected seq 8, got 9", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["results"]["verdict"], "fail")
        self.assertGreaterEqual(data["results"]["failed"], 1)
        self.assertTrue(
            any(
                check["status"] == "fail"
                for check in data["results"]["checks"]
            )
        )

    def test_sync_offset_reporting(self) -> None:
        path = self.directory / "sync-offset.pcap"
        write_pcap(
            path,
            [
                (
                    10.000001,
                    ethernet_frame(
                        ptp_payload(
                            0,
                            clock_identity=MASTER,
                            sequence_id=7,
                            flags=0x0200,
                        )
                    ),
                ),
                (
                    10.001,
                    ethernet_frame(
                        ptp_payload(
                            8,
                            clock_identity=MASTER,
                            sequence_id=7,
                            origin_timestamp_ns=10_000_000_000,
                        )
                    ),
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["sync_offset"]["count"], 1)
        self.assertAlmostEqual(
            data["sync_offset"]["last_offset_ns"], 1000.0, places=3
        )
        clocks = {entry["clock_identity"]: entry for entry in data["clocks"]}
        master = clocks[format_clock_identity(MASTER)]
        self.assertEqual(master["sync_offset"]["count"], 1)
        exchange = master["sync_offset"]["exchanges"][0]
        self.assertEqual(exchange["offset_ns"], 1000.0)
        self.assertIsNone(exchange["path_delay_ns"])

        code, stdout, stderr = _run(["-r", str(path), "--show-offset"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("slave-master offset", stdout)
        self.assertIn("seq 7", stdout)
        self.assertIn("Sync offset: measured", stdout)
        self.assertEqual(
            sum(
                1
                for line in stdout.splitlines()
                if line.startswith("Offset sync ")
            ),
            1,
        )

    def test_sync_sequence_reporting(self) -> None:
        path = self.directory / "sync.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(0, clock_identity=MASTER, sequence_id=7)
                ),
                ethernet_frame(
                    ptp_payload(8, clock_identity=MASTER, sequence_id=7)
                ),
                ethernet_frame(
                    ptp_payload(0, clock_identity=MASTER, sequence_id=8)
                ),
                ethernet_frame(
                    ptp_payload(8, clock_identity=MASTER, sequence_id=8)
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(
            data["sync_sequence"],
            {
                "syncs": 2,
                "follow_ups": 2,
                "errors": 0,
                "unmatched_follow_ups": 0,
            },
        )
        master = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(MASTER)
        )
        self.assertEqual(
            master["last_sequence"], {"Sync": 8, "Follow_Up": 8}
        )
        self.assertEqual(
            master["sync_sequence"],
            {"syncs": 2, "follow_ups": 2, "errors": []},
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Sync sequence: OK", stdout)

    def test_sync_sequence_failure_reporting(self) -> None:
        path = self.directory / "sync-bad.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(0, clock_identity=MASTER, sequence_id=7)
                ),
                ethernet_frame(
                    ptp_payload(8, clock_identity=MASTER, sequence_id=8)
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Sync sequence: FAILED", stdout)
        self.assertIn("Follow_Up: expected 7, got 8", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["sync_sequence"]["errors"], 1)
        master = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(MASTER)
        )
        error = master["sync_sequence"]["errors"][0]
        self.assertEqual(error["kind"], "sync_follow_up")
        self.assertEqual(error["expected"], 7)
        self.assertEqual(error["actual"], 8)

    def test_timing_reporting(self) -> None:
        path = self.directory / "timing.pcap"
        entries = [
            (
                10.0,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=0,
                        flags=0x0200,
                    )
                ),
            ),
            (
                10.005,
                ethernet_frame(
                    ptp_payload(
                        8,
                        clock_identity=MASTER,
                        sequence_id=0,
                        origin_timestamp_ns=1_000_000_000_000,
                    )
                ),
            ),
            (
                10.125,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=1,
                        flags=0x0200,
                    )
                ),
            ),
            (
                10.130,
                ethernet_frame(
                    ptp_payload(
                        8,
                        clock_identity=MASTER,
                        sequence_id=1,
                        origin_timestamp_ns=1_000_125_000_000,
                    )
                ),
            ),
            (
                10.0,
                ethernet_frame(
                    ptp_payload(
                        2, clock_identity=MASTER, sequence_id=0
                    )
                ),
            ),
            (
                10.001,
                ethernet_frame(
                    ptp_payload(
                        3,
                        clock_identity=SLAVE,
                        sequence_id=0,
                        flags=0x0200,
                        requesting_clock_identity=MASTER,
                        origin_timestamp_ns=1_000_000_000_000,
                    )
                ),
            ),
            (
                10.002,
                ethernet_frame(
                    ptp_payload(
                        10,
                        clock_identity=SLAVE,
                        sequence_id=0,
                        requesting_clock_identity=MASTER,
                        origin_timestamp_ns=1_000_000_050_000,
                    )
                ),
            ),
            (
                11.0,
                ethernet_frame(
                    ptp_payload(
                        2, clock_identity=MASTER, sequence_id=1
                    )
                ),
            ),
            (
                11.001,
                ethernet_frame(
                    ptp_payload(
                        3,
                        clock_identity=SLAVE,
                        sequence_id=1,
                        flags=0x0200,
                        requesting_clock_identity=MASTER,
                        origin_timestamp_ns=1_001_000_000_000,
                    )
                ),
            ),
            (
                11.002,
                ethernet_frame(
                    ptp_payload(
                        10,
                        clock_identity=SLAVE,
                        sequence_id=1,
                        requesting_clock_identity=MASTER,
                        origin_timestamp_ns=1_001_000_050_000,
                    )
                ),
            ),
        ]
        entries.sort(key=lambda entry: entry[0])
        write_pcap(path, entries)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertIn("interval_targets", data["sync_timing"])
        for block in (
            data["sync_timing"],
            data["pdelay_timing"],
            data["sync_follow_up_time"],
            data["pdelay_request_receipt_time"],
            data["pdelay_response_origin_time"],
        ):
            block.pop("interval_targets", None)
        self.assertEqual(
            data["sync_timing"],
            {
                "intervals": 1,
                "interval_target": 0.125,
                "two_step_syncs": 2,
                "two_step_follow_ups": 2,
                "errors": 0,
            },
        )
        self.assertEqual(
            data["pdelay_timing"],
            {
                "intervals": 1,
                "interval_target": 1.0,
                "two_step_responses": 2,
                "two_step_follow_ups": 2,
                "errors": 0,
            },
        )
        self.assertEqual(
            data["sync_follow_up_time"],
            {
                "intervals": 1,
                "interval_target": 0.125,
                "errors": 0,
            },
        )
        self.assertEqual(
            data["pdelay_request_receipt_time"],
            {
                "intervals": 1,
                "interval_target": 1.0,
                "errors": 0,
            },
        )
        self.assertEqual(
            data["pdelay_response_origin_time"],
            {
                "intervals": 1,
                "interval_target": 1.0,
                "errors": 0,
            },
        )
        master = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(MASTER)
        )
        slave = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(SLAVE)
        )
        for block in (
            master["sync_timing"],
            master["sync_follow_up_time"],
            slave["pdelay_timing"],
            slave["pdelay_request_receipt_time"],
            slave["pdelay_response_origin_time"],
        ):
            block.pop("interval_targets", None)
        self.assertEqual(
            master["sync_timing"],
            {
                "intervals": 1,
                "interval_target": 0.125,
                "two_step_syncs": 2,
                "two_step_follow_ups": 2,
                "errors": [],
            },
        )
        self.assertEqual(slave["pdelay_timing"]["two_step_responses"], 2)
        self.assertEqual(slave["pdelay_timing"]["errors"], [])
        self.assertEqual(
            slave["pdelay_request_receipt_time"],
            {
                "intervals": 1,
                "interval_target": 1.0,
                "errors": [],
            },
        )
        self.assertEqual(
            slave["pdelay_response_origin_time"],
            {
                "intervals": 1,
                "interval_target": 1.0,
                "errors": [],
            },
        )
        self.assertEqual(
            master["sync_follow_up_time"],
            {
                "intervals": 1,
                "interval_target": 0.125,
                "errors": [],
            },
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Sync timing: OK", stdout)
        self.assertIn("Sync Follow_Up time: OK", stdout)
        self.assertIn("Pdelay timing: OK", stdout)
        self.assertIn("Pdelay_Resp requestReceipt: OK", stdout)
        self.assertIn("Pdelay_Resp_Follow_Up responseOrigin: OK", stdout)

    def test_missing_two_step_follow_up_reporting(self) -> None:
        path = self.directory / "missing-followup.pcap"
        entries = [
            (
                10.0,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=0,
                        flags=0x0200,
                    )
                ),
            ),
            (
                10.125,
                ethernet_frame(
                    ptp_payload(
                        0,
                        clock_identity=MASTER,
                        sequence_id=1,
                        flags=0x0200,
                    )
                ),
            ),
            (
                10.200,
                ethernet_frame(
                    b"\x00" * 28, ethertype=ETHERTYPE_IPV4
                ),
            ),
        ]
        write_pcap(path, entries)

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Sync timing: FAILED", stdout)
        self.assertIn("missing within 10 ms", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["sync_timing"]["errors"], 2)

    def test_pdelay_sequence_failure_reporting(self) -> None:
        path = self.directory / "pdelay-bad.pcap"
        write_pcap(
            path,
            [
                ethernet_frame(
                    ptp_payload(2, clock_identity=MASTER, sequence_id=10)
                ),
                ethernet_frame(
                    ptp_payload(
                        3,
                        clock_identity=SLAVE,
                        sequence_id=11,
                        requesting_clock_identity=MASTER,
                    )
                ),
            ],
        )

        code, stdout, stderr = _run(["-r", str(path)])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Pdelay sequence: FAILED", stdout)
        self.assertIn("Pdelay_Resp: expected 10, got 11", stdout)

        code, stdout, stderr = _run(["-r", str(path), "--json"])
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["pdelay_sequence"]["errors"], 1)
        master = next(
            entry
            for entry in data["clocks"]
            if entry["clock_identity"] == format_clock_identity(MASTER)
        )
        error = master["pdelay_sequence"]["errors"][0]
        self.assertEqual(error["kind"], "response")
        self.assertEqual(error["expected"], 10)
        self.assertEqual(error["actual"], 11)
        self.assertEqual(
            error["source_clock_identity"], format_clock_identity(SLAVE)
        )

    def test_invalid_filter(self) -> None:
        code, stdout, stderr = _run(
            ["-r", str(self.path), "--filter", "not a valid filter"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("invalid capture filter", stderr)

    def test_missing_file(self) -> None:
        code, stdout, stderr = _run(
            ["-r", str(self.directory / "missing.pcap")]
        )
        self.assertEqual(code, 1)
        self.assertIn("cannot open capture file", stderr)

    def test_missing_source(self) -> None:
        code, stdout, stderr = _run([])
        self.assertEqual(code, 2)
        self.assertIn("one of -i/--interface or -r/--read is required", stderr)

    def test_version(self) -> None:
        code, stdout, stderr = _run(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("pyptpchecker 0.2.0", stdout)

    def test_live_capture_path_with_fake_handle(self) -> None:
        frames = [
            Packet(
                timestamp=1.0 + index * 0.1,
                data=ethernet_frame(ptp_payload(0, clock_identity=MASTER)),
                wire_len=60,
            )
            for index in range(3)
        ]

        class FakeCapture:
            offline = False
            source = "fake0"
            linktype = DLT_EN10MB
            datalink_name = "EN10MB"

            def __init__(self) -> None:
                self.frames = list(frames)
                self.filters = []
                self.closed = False

            def set_filter(self, expression: str) -> None:
                self.filters.append(expression)

            def next_packet(self):
                if not self.frames:
                    raise KeyboardInterrupt
                return self.frames.pop(0)

            def close(self) -> None:
                self.closed = True

        fake = FakeCapture()
        with mock.patch(
            "pyptpchecker.cli.Capture.open_live", return_value=fake
        ):
            code, stdout, stderr = _run(
                ["-i", "fake0", "--count", "2", "--json"]
            )

        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["source"]["kind"], "live")
        self.assertEqual(data["source"]["interface"], "fake0")
        self.assertEqual(data["capture"]["ptp_messages"], 2)
        self.assertTrue(fake.filters)
        self.assertTrue(fake.closed)

    def test_live_timestamp_source_reporting(self) -> None:
        frame = Packet(
            timestamp=1.0,
            data=ethernet_frame(ptp_payload(0, clock_identity=MASTER)),
            wire_len=60,
        )

        class FakeCapture:
            offline = False
            source = "fake0"
            linktype = DLT_EN10MB
            datalink_name = "EN10MB"
            tstamp_type_name = "adapter"
            tstamp_precision_name = "ns"
            tstamp_fallback = False

            def __init__(self) -> None:
                self.frames = [frame]

            def set_filter(self, expression: str) -> None:
                pass

            def next_packet(self):
                if not self.frames:
                    raise KeyboardInterrupt
                return self.frames.pop(0)

            def close(self) -> None:
                pass

        fake = FakeCapture()
        with mock.patch(
            "pyptpchecker.cli.Capture.open_live", return_value=fake
        ):
            code, stdout, stderr = _run(
                ["-i", "fake0", "--count", "1", "--json"]
            )
        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["source"]["timestamp_type"], "adapter")
        self.assertEqual(data["source"]["timestamp_precision"], "ns")
        self.assertFalse(data["source"]["timestamp_fallback"])

        fake = FakeCapture()
        with mock.patch(
            "pyptpchecker.cli.Capture.open_live", return_value=fake
        ):
            code, stdout, stderr = _run(["-i", "fake0", "--count", "1"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("timestamps adapter/ns", stdout)

    def test_live_capture_stops_cleanly_on_ctrl_c(self) -> None:
        frames = [
            Packet(
                timestamp=1.0,
                data=ethernet_frame(ptp_payload(0, clock_identity=MASTER)),
                wire_len=60,
            )
        ]

        class FakeCapture:
            offline = False
            source = "fake0"
            linktype = DLT_EN10MB
            datalink_name = "EN10MB"

            def __init__(self) -> None:
                self.frames = list(frames)

            def set_filter(self, expression: str) -> None:
                pass

            def next_packet(self):
                if not self.frames:
                    raise KeyboardInterrupt
                return self.frames.pop(0)

            def close(self) -> None:
                pass

        with mock.patch(
            "pyptpchecker.cli.Capture.open_live", return_value=FakeCapture()
        ):
            code, stdout, stderr = _run(["-i", "fake0", "--json"])

        self.assertEqual(code, 0, stderr)
        data = json.loads(stdout)
        self.assertEqual(data["capture"]["ptp_messages"], 1)
        self.assertEqual(data["capture"]["clock_identities"], 1)


if __name__ == "__main__":
    unittest.main()

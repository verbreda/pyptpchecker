"""Unit tests for PTP frame parsing and statistics."""

from __future__ import annotations

import unittest
from typing import Optional

from pyptpchecker.model import ANNOUNCE
from pyptpchecker.pcap import DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2
from pyptpchecker.ptp import (
    FOLLOW_UP,
    FOLLOW_UP_TIMEOUT,
    INTERVAL_TOLERANCE,
    PDELAY_INTERVAL,
    PDELAY_REQ,
    PDELAY_RESP,
    PDELAY_RESP_FOLLOW_UP,
    PTP_FLAG_TWO_STEP,
    SYNC,
    SYNC_INTERVAL,
    PtpStats,
    format_clock_identity,
    message_type_name,
    ordered_message_types,
    parse_ptp_header,
    ptp_payload_offset,
)
from tests.helpers import (
    ETHERTYPE_IPV4,
    MASTER,
    OTHER,
    SLAVE,
    ethernet_frame,
    ptp_payload,
    sll2_frame,
    sll_frame,
)


class ParsingTests(unittest.TestCase):
    def test_format_clock_identity(self) -> None:
        self.assertEqual(
            format_clock_identity(bytes.fromhex("001b21fffeaabbcc")),
            "00:1b:21:ff:fe:aa:bb:cc",
        )

    def test_message_type_names(self) -> None:
        self.assertEqual(message_type_name(0), "Sync")
        self.assertEqual(message_type_name(8), "Follow_Up")
        self.assertEqual(message_type_name(10), "Pdelay_Resp_Follow_Up")
        self.assertEqual(message_type_name(14), "Reserved_0xE")
        self.assertEqual(
            ordered_message_types([13, 0, 8, 14, 1]), [0, 8, 1, 13, 14]
        )

    def test_parse_ethernet(self) -> None:
        payload = ptp_payload(
            0,
            domain=3,
            clock_identity=MASTER,
            port_number=2,
            sequence_id=42,
            flags=0x0208,
            correction_raw=-12345,
        )
        frame = ethernet_frame(payload)

        offset = ptp_payload_offset(frame, DLT_EN10MB)
        self.assertEqual(offset, 14)

        message = parse_ptp_header(frame, offset)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertEqual(message.message_type, 0)
        self.assertEqual(message.type_name, "Sync")
        self.assertEqual(message.version, 2)
        self.assertEqual(message.domain, 3)
        self.assertEqual(message.clock_identity, MASTER)
        self.assertEqual(message.port_number, 2)
        self.assertEqual(message.sequence_id, 42)
        self.assertEqual(message.flags, 0x0208)
        self.assertEqual(message.correction_raw, -12345)
        self.assertAlmostEqual(message.correction_ns, -12345 / 65536.0)
        self.assertEqual(message.log_message_interval, -3)

    def test_parse_vlan_and_qinq(self) -> None:
        payload = ptp_payload(11)
        single = ethernet_frame(payload, vlan_tags=(100,))
        double = ethernet_frame(payload, vlan_tags=(200, 100))
        triple = ethernet_frame(payload, vlan_tags=(300, 200, 100))

        self.assertEqual(ptp_payload_offset(single, DLT_EN10MB), 18)
        self.assertEqual(ptp_payload_offset(double, DLT_EN10MB), 22)
        self.assertEqual(ptp_payload_offset(triple, DLT_EN10MB), 26)
        self.assertIsNotNone(parse_ptp_header(single, 18))
        self.assertIsNotNone(parse_ptp_header(double, 22))
        self.assertIsNotNone(parse_ptp_header(triple, 26))

    def test_too_many_vlan_tags(self) -> None:
        frame = ethernet_frame(
            ptp_payload(0), vlan_tags=(400, 300, 200, 100)
        )
        self.assertIsNone(ptp_payload_offset(frame, DLT_EN10MB))

    def test_parse_linux_sll(self) -> None:
        payload = ptp_payload(0)
        plain = sll_frame(payload)
        tagged = sll_frame(payload, vlan_tags=(100,))
        qinq = sll_frame(payload, vlan_tags=(200, 100))

        self.assertEqual(ptp_payload_offset(plain, DLT_LINUX_SLL), 16)
        self.assertEqual(ptp_payload_offset(tagged, DLT_LINUX_SLL), 20)
        self.assertEqual(ptp_payload_offset(qinq, DLT_LINUX_SLL), 24)
        self.assertIsNotNone(parse_ptp_header(plain, 16))
        self.assertIsNotNone(parse_ptp_header(tagged, 20))
        self.assertIsNotNone(parse_ptp_header(qinq, 24))

    def test_parse_linux_sll2(self) -> None:
        payload = ptp_payload(0)
        plain = sll2_frame(payload)
        tagged = sll2_frame(payload, vlan_tags=(100,))
        qinq = sll2_frame(payload, vlan_tags=(200, 100))
        triple = sll2_frame(payload, vlan_tags=(300, 200, 100))

        self.assertEqual(ptp_payload_offset(plain, DLT_LINUX_SLL2), 20)
        self.assertEqual(ptp_payload_offset(tagged, DLT_LINUX_SLL2), 24)
        self.assertEqual(ptp_payload_offset(qinq, DLT_LINUX_SLL2), 28)
        self.assertEqual(ptp_payload_offset(triple, DLT_LINUX_SLL2), 32)
        self.assertIsNotNone(parse_ptp_header(plain, 20))
        self.assertIsNotNone(parse_ptp_header(tagged, 24))
        self.assertIsNotNone(parse_ptp_header(qinq, 28))
        self.assertIsNotNone(parse_ptp_header(triple, 32))

    def test_pdelay_resp_follow_up_type(self) -> None:
        frame = ethernet_frame(ptp_payload(10, clock_identity=MASTER))
        message = parse_ptp_header(frame, ptp_payload_offset(frame, DLT_EN10MB))
        self.assertIsNotNone(message)
        assert message is not None
        self.assertEqual(message.message_type, 0x0A)
        self.assertEqual(message.type_name, "Pdelay_Resp_Follow_Up")

    def test_parse_pdelay_requesting_port_identity(self) -> None:
        for message_type in (3, 10):
            with self.subTest(message_type=message_type):
                payload = ptp_payload(
                    message_type,
                    clock_identity=SLAVE,
                    requesting_clock_identity=MASTER,
                    requesting_port_number=2,
                )
                frame = ethernet_frame(payload)
                message = parse_ptp_header(
                    frame, ptp_payload_offset(frame, DLT_EN10MB)
                )
                self.assertIsNotNone(message)
                assert message is not None
                self.assertEqual(message.requesting_clock_identity, MASTER)
                self.assertEqual(message.requesting_port_number, 2)

        sync = ethernet_frame(ptp_payload(0))
        message = parse_ptp_header(sync, 14)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertIsNone(message.requesting_clock_identity)
        self.assertIsNone(message.requesting_port_number)

    def test_parse_header_fields(self) -> None:
        frame = ethernet_frame(
            ptp_payload(
                0,
                domain=7,
                version=2,
                minor_version=1,
                transport_specific=1,
            )
        )
        message = parse_ptp_header(frame, 14)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertEqual(message.major_sdo_id, 1)
        self.assertEqual(message.minor_version_ptp, 1)
        self.assertEqual(message.version, 2)
        self.assertEqual(message.domain, 7)

    def test_parse_origin_timestamp(self) -> None:
        origin_ns = 1_188_290 * 1_000_000_000 + 927_222_883
        for message_type in (SYNC, FOLLOW_UP):
            with self.subTest(message_type=message_type):
                frame = ethernet_frame(
                    ptp_payload(
                        message_type,
                        origin_timestamp_ns=origin_ns,
                    )
                )
                message = parse_ptp_header(frame, 14)
                self.assertIsNotNone(message)
                assert message is not None
                self.assertEqual(message.origin_timestamp_ns, origin_ns)

        zero = ethernet_frame(ptp_payload(FOLLOW_UP))
        message = parse_ptp_header(zero, 14)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertEqual(message.origin_timestamp_ns, 0)

    def test_parse_pdelay_timestamps(self) -> None:
        receipt_ns = 1_188_291 * 1_000_000_000 + 869_375_344
        origin_ns = receipt_ns + 50_000
        for message_type, expected in (
            (PDELAY_RESP, receipt_ns),
            (PDELAY_RESP_FOLLOW_UP, origin_ns),
        ):
            with self.subTest(message_type=message_type):
                frame = ethernet_frame(
                    ptp_payload(
                        message_type,
                        clock_identity=SLAVE,
                        requesting_clock_identity=MASTER,
                        origin_timestamp_ns=expected,
                    )
                )
                message = parse_ptp_header(frame, 14)
                self.assertIsNotNone(message)
                assert message is not None
                if message_type == PDELAY_RESP:
                    self.assertEqual(
                        message.request_receipt_timestamp_ns, expected
                    )
                    self.assertIsNone(
                        message.response_origin_timestamp_ns
                    )
                else:
                    self.assertEqual(
                        message.response_origin_timestamp_ns, expected
                    )
                    self.assertIsNone(
                        message.request_receipt_timestamp_ns
                    )

    def test_parse_truncated_pdelay_body(self) -> None:
        payload = ptp_payload(3, body_length=10)
        frame = ethernet_frame(payload)
        message = parse_ptp_header(frame, 14)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertIsNone(message.requesting_clock_identity)

    def test_non_ptp_frames(self) -> None:
        ipv4 = ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4)
        self.assertIsNone(ptp_payload_offset(ipv4, DLT_EN10MB))
        self.assertIsNone(ptp_payload_offset(b"\x00" * 10, DLT_EN10MB))
        self.assertIsNone(ptp_payload_offset(b"", DLT_LINUX_SLL2))
        self.assertIsNone(ptp_payload_offset(ipv4, 228))

    def test_malformed_ptp(self) -> None:
        short = ethernet_frame(b"\x00" * 20)
        self.assertIsNone(parse_ptp_header(short, 14))

        bad_length = ptp_payload(0, message_length=10)
        frame = ethernet_frame(bad_length)
        self.assertIsNone(parse_ptp_header(frame, 14))

    def test_large_frame_ignored_as_trailing_data(self) -> None:
        payload = ptp_payload(0) + b"\x00" * 40
        frame = ethernet_frame(payload)
        message = parse_ptp_header(frame, 14)
        self.assertIsNotNone(message)
        assert message is not None
        self.assertEqual(message.message_length, 44)


class StatsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stats = PtpStats()
        frames = [
            ethernet_frame(ptp_payload(0, clock_identity=MASTER, sequence_id=0)),
            ethernet_frame(ptp_payload(0, clock_identity=MASTER, sequence_id=1)),
            ethernet_frame(ptp_payload(8, clock_identity=MASTER, sequence_id=0)),
            ethernet_frame(ptp_payload(8, clock_identity=MASTER, sequence_id=1)),
            ethernet_frame(ptp_payload(11, clock_identity=MASTER)),
            ethernet_frame(ptp_payload(1, clock_identity=SLAVE, sequence_id=0)),
            ethernet_frame(ptp_payload(1, clock_identity=SLAVE, sequence_id=1)),
        ]
        for index, frame in enumerate(frames):
            self.stats.add_frame(frame, DLT_EN10MB, 1000.0 + index * 0.5)

    def test_counts(self) -> None:
        self.assertEqual(self.stats.frames, 7)
        self.assertEqual(self.stats.non_ptp, 0)
        self.assertEqual(self.stats.ptp_messages, 7)
        self.assertEqual(len(self.stats.clocks), 2)
        self.assertEqual(self.stats.message_types(), [0, 8, 1, 11])

        master = self.stats.clocks[MASTER]
        slave = self.stats.clocks[SLAVE]

        self.assertEqual(master.total_tx, 5)
        self.assertEqual(master.tx[0], 2)
        self.assertEqual(master.tx[8], 2)
        self.assertEqual(master.tx[11], 1)
        self.assertEqual(self.stats.rx_count(master, 1), 2)
        self.assertEqual(self.stats.rx_count(master, 0), 0)
        self.assertEqual(self.stats.rx_total(master), 2)

        self.assertEqual(slave.total_tx, 2)
        self.assertEqual(self.stats.rx_count(slave, 0), 2)
        self.assertEqual(self.stats.rx_count(slave, 8), 2)
        self.assertEqual(self.stats.rx_count(slave, 11), 1)
        self.assertEqual(self.stats.rx_total(slave), 5)

        self.assertEqual(master.last_sequence, {0: 1, 8: 1, 11: 0})
        self.assertEqual(slave.last_sequence, {1: 1})

    def test_timestamps(self) -> None:
        self.assertEqual(self.stats.first_timestamp, 1000.0)
        self.assertAlmostEqual(self.stats.last_timestamp or 0.0, 1003.0)
        self.assertAlmostEqual(self.stats.duration or 0.0, 3.0)

    def test_domains_and_ports(self) -> None:
        master = self.stats.clocks[MASTER]
        self.assertEqual(master.domains, {0})
        self.assertEqual(master.ports, {1})

    def test_domain_filter(self) -> None:
        stats = PtpStats(domains={1})
        stats.add_frame(
            ethernet_frame(ptp_payload(0, domain=0, clock_identity=MASTER)),
            DLT_EN10MB,
            1.0,
        )
        stats.add_frame(
            ethernet_frame(ptp_payload(0, domain=1, clock_identity=OTHER)),
            DLT_EN10MB,
            2.0,
        )
        self.assertEqual(stats.ptp_messages, 1)
        self.assertEqual(stats.filtered_domain, 1)
        self.assertIn(OTHER, stats.clocks)
        self.assertNotIn(MASTER, stats.clocks)

    def test_version_filter(self) -> None:
        stats = PtpStats()
        stats.add_frame(
            ethernet_frame(ptp_payload(0, version=1, clock_identity=MASTER)),
            DLT_EN10MB,
            1.0,
        )
        self.assertEqual(stats.ptp_messages, 0)
        self.assertEqual(stats.unsupported_version, 1)
        self.assertEqual(stats.non_ptp, 0)

    def test_non_ptp_and_malformed(self) -> None:
        stats = PtpStats()
        stats.add_frame(
            ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4),
            DLT_EN10MB,
            1.0,
        )
        stats.add_frame(ethernet_frame(b"\x00" * 10), DLT_EN10MB, 2.0)
        self.assertEqual(stats.frames, 2)
        self.assertEqual(stats.non_ptp, 1)
        self.assertEqual(stats.malformed, 1)
        self.assertEqual(stats.ptp_messages, 0)

    def test_unknown_message_type(self) -> None:
        stats = PtpStats()
        stats.add_frame(
            ethernet_frame(ptp_payload(14, clock_identity=MASTER)),
            DLT_EN10MB,
            1.0,
        )
        self.assertEqual(stats.message_types(), [14])
        self.assertEqual(message_type_name(14), "Reserved_0xE")


class SyncSequenceTests(unittest.TestCase):
    def _add(
        self,
        stats: PtpStats,
        clock: bytes,
        message_type: int,
        sequence_id: int,
        *,
        timestamp: float = 1.0,
    ) -> None:
        frame = ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=clock,
                sequence_id=sequence_id,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, timestamp)

    def test_valid_exchange(self) -> None:
        stats = PtpStats()
        for index, sequence in enumerate((10, 11, 12)):
            self._add(stats, MASTER, SYNC, sequence, timestamp=index)
            self._add(
                stats, MASTER, FOLLOW_UP, sequence, timestamp=index + 0.001
            )

        state = stats.sync[MASTER]
        self.assertEqual(state.syncs, 3)
        self.assertEqual(state.followups, 3)
        self.assertEqual(state.errors, [])
        self.assertEqual(stats.sync_error_count, 0)
        self.assertEqual(stats.sync_count, 3)
        self.assertEqual(stats.sync_followup_count, 3)
        self.assertEqual(stats.clocks[MASTER].last_sequence[SYNC], 12)
        self.assertEqual(stats.clocks[MASTER].last_sequence[FOLLOW_UP], 12)

    def test_sync_sequence_gap(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 10)
        self._add(stats, MASTER, SYNC, 12)

        errors = stats.sync[MASTER].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync")
        self.assertEqual(errors[0].expected, 11)
        self.assertEqual(errors[0].actual, 12)

    def test_sync_sequence_wrap(self) -> None:
        stats = PtpStats()
        for sequence in (65534, 65535, 0, 1):
            self._add(stats, MASTER, SYNC, sequence)
        self.assertEqual(stats.sync[MASTER].errors, [])

    def test_follow_up_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 5)
        self._add(stats, MASTER, FOLLOW_UP, 4)

        errors = stats.sync[MASTER].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_follow_up")
        self.assertEqual(errors[0].expected, 5)
        self.assertEqual(errors[0].actual, 4)

    def test_batched_syncs_and_follow_ups(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 20)
        self._add(stats, MASTER, SYNC, 21)
        self._add(stats, MASTER, FOLLOW_UP, 20)
        self._add(stats, MASTER, FOLLOW_UP, 21)

        state = stats.sync[MASTER]
        self.assertEqual(state.errors, [])
        self.assertEqual(state.followups, 2)

    def test_follow_up_from_other_clock_is_unmatched(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 5)
        self._add(stats, SLAVE, FOLLOW_UP, 5)

        self.assertEqual(stats.sync[MASTER].errors, [])
        self.assertEqual(stats.sync_unmatched_followups, 1)
        self.assertNotIn(SLAVE, stats.sync)

    def test_follow_up_before_sync_is_unmatched(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, FOLLOW_UP, 5)
        self.assertEqual(stats.sync_unmatched_followups, 1)

    def test_sync_without_follow_up(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 1)
        self._add(stats, MASTER, SYNC, 2)
        self.assertEqual(stats.sync[MASTER].errors, [])
        self.assertEqual(stats.sync[MASTER].followups, 0)


class PdelaySequenceTests(unittest.TestCase):
    def _add(
        self,
        stats: PtpStats,
        source_clock: bytes,
        message_type: int,
        sequence_id: int,
        *,
        requester: Optional[bytes] = None,
        timestamp: float = 1.0,
    ) -> None:
        frame = ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=source_clock,
                sequence_id=sequence_id,
                requesting_clock_identity=requester,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, timestamp)

    def test_valid_exchange(self) -> None:
        stats = PtpStats()
        for index, sequence in enumerate((17530, 17531, 17532)):
            timestamp = 1000.0 + index
            self._add(
                stats,
                MASTER,
                PDELAY_REQ,
                sequence,
                timestamp=timestamp,
            )
            self._add(
                stats,
                SLAVE,
                PDELAY_RESP,
                sequence,
                requester=MASTER,
                timestamp=timestamp + 0.001,
            )
            self._add(
                stats,
                SLAVE,
                PDELAY_RESP_FOLLOW_UP,
                sequence,
                requester=MASTER,
                timestamp=timestamp + 0.002,
            )

        state = stats.pdelay[MASTER]
        self.assertEqual(state.requests, 3)
        self.assertEqual(state.responses, 3)
        self.assertEqual(state.followups, 3)
        self.assertEqual(state.errors, [])
        self.assertEqual(stats.pdelay_error_count, 0)
        self.assertEqual(stats.pdelay_checked_count, 6)
        self.assertEqual(stats.pdelay_response_count, 3)
        self.assertEqual(stats.pdelay_followup_count, 3)
        self.assertEqual(stats.clocks[MASTER].last_sequence[PDELAY_REQ], 17532)
        self.assertEqual(stats.clocks[SLAVE].last_sequence[PDELAY_RESP], 17532)
        self.assertEqual(
            stats.clocks[SLAVE].last_sequence[PDELAY_RESP_FOLLOW_UP], 17532
        )

    def test_request_sequence_gap(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, PDELAY_REQ, 10)
        self._add(stats, MASTER, PDELAY_REQ, 12)

        errors = stats.pdelay[MASTER].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "request")
        self.assertEqual(errors[0].expected, 11)
        self.assertEqual(errors[0].actual, 12)

    def test_request_sequence_wrap(self) -> None:
        stats = PtpStats()
        for sequence in (65534, 65535, 0, 1):
            self._add(stats, MASTER, PDELAY_REQ, sequence)
        self.assertEqual(stats.pdelay[MASTER].errors, [])

    def test_response_and_follow_up_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, PDELAY_REQ, 5)
        self._add(stats, SLAVE, PDELAY_RESP, 6, requester=MASTER)
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 7, requester=MASTER)

        errors = stats.pdelay[MASTER].errors
        self.assertEqual(len(errors), 2)
        self.assertEqual(
            [(error.kind, error.expected, error.actual) for error in errors],
            [("response", 5, 6), ("follow_up", 5, 7)],
        )
        self.assertEqual(errors[0].source_clock_identity, SLAVE)
        self.assertEqual(stats.pdelay[MASTER].responses, 1)
        self.assertEqual(stats.pdelay[MASTER].followups, 1)

    def test_response_to_unseen_requester_is_unmatched(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, PDELAY_REQ, 5)
        self._add(stats, SLAVE, PDELAY_RESP, 5, requester=OTHER)

        self.assertEqual(stats.pdelay[MASTER].errors, [])
        self.assertEqual(stats.pdelay_unmatched_responses, 1)
        self.assertNotIn(OTHER, stats.pdelay)

    def test_response_before_request_is_unmatched(self) -> None:
        stats = PtpStats()
        self._add(stats, SLAVE, PDELAY_RESP, 5, requester=MASTER)
        self.assertEqual(stats.pdelay_unmatched_responses, 1)

    def test_batched_requests_and_responses(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, PDELAY_REQ, 20)
        self._add(stats, MASTER, PDELAY_REQ, 21)
        self._add(stats, SLAVE, PDELAY_RESP, 20, requester=MASTER)
        self._add(stats, SLAVE, PDELAY_RESP, 21, requester=MASTER)
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 20, requester=MASTER)
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 21, requester=MASTER)

        state = stats.pdelay[MASTER]
        self.assertEqual(state.errors, [])
        self.assertEqual(state.requests, 2)
        self.assertEqual(state.responses, 2)
        self.assertEqual(state.followups, 2)

    def test_truncated_response_body_is_unparsed(self) -> None:
        stats = PtpStats()
        frame = ethernet_frame(ptp_payload(PDELAY_RESP, body_length=10))
        stats.add_frame(frame, DLT_EN10MB, 1.0)
        self.assertEqual(stats.pdelay_unparsed, 1)


class MultiDomainMasterTests(unittest.TestCase):
    def test_multiple_masters_and_domains(self) -> None:
        master_a = MASTER
        master_b = OTHER
        slave = SLAVE
        stats = PtpStats()

        # Domain 0: master_a is grandmaster.
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    SYNC,
                    clock_identity=master_a,
                    domain=0,
                    sequence_id=1,
                    flags=0x0200,
                )
            ),
            DLT_EN10MB,
            1.0,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    FOLLOW_UP, clock_identity=master_a, domain=0, sequence_id=1
                )
            ),
            DLT_EN10MB,
            1.001,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_REQ,
                    clock_identity=slave,
                    domain=0,
                    sequence_id=10,
                    port_number=2,
                )
            ),
            DLT_EN10MB,
            1.010,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_RESP,
                    clock_identity=master_a,
                    domain=0,
                    sequence_id=10,
                    port_number=1,
                    flags=0x0200,
                    requesting_clock_identity=slave,
                    requesting_port_number=2,
                )
            ),
            DLT_EN10MB,
            1.011,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_RESP_FOLLOW_UP,
                    clock_identity=master_a,
                    domain=0,
                    sequence_id=10,
                    port_number=1,
                    requesting_clock_identity=slave,
                    requesting_port_number=2,
                )
            ),
            DLT_EN10MB,
            1.012,
        )

        # Domain 1: master_b is grandmaster (independent domain).
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    SYNC,
                    clock_identity=master_b,
                    domain=1,
                    sequence_id=1,
                    flags=0x0200,
                )
            ),
            DLT_EN10MB,
            2.0,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    FOLLOW_UP, clock_identity=master_b, domain=1, sequence_id=1
                )
            ),
            DLT_EN10MB,
            2.001,
        )

        stats.finalize(3.0)

        self.assertIn(master_a, stats.clocks)
        self.assertIn(master_b, stats.clocks)
        self.assertIn(slave, stats.clocks)
        self.assertEqual(stats.clocks[master_a].domains, {0})
        self.assertEqual(stats.clocks[master_b].domains, {1})
        # Per-domain records are tracked separately.
        self.assertIn((0, master_a), stats.clock_records)
        self.assertIn((1, master_b), stats.clock_records)
        # No cross-domain check errors.
        self.assertEqual(stats.total_check_errors, 0)

    def test_same_clock_identity_different_domains_sequence_isolated(self) -> None:
        stats = PtpStats()
        # Same clock identity appears in domain 0 and 1 with independent sequences.
        # Sequence/timing checks are keyed by (domain, clock, port), so they must
        # not cross-contaminate. Header consistency will report domainNumber change
        # per requirement (same clock identity must use consistent fields).
        for ts, seq in [(1.0, 1), (1.125, 2)]:
            stats.add_frame(
                ethernet_frame(
                    ptp_payload(
                        SYNC, clock_identity=MASTER, domain=0, sequence_id=seq
                    )
                ),
                DLT_EN10MB,
                ts,
            )
        for ts, seq in [(2.0, 100), (2.125, 101)]:
            stats.add_frame(
                ethernet_frame(
                    ptp_payload(
                        SYNC, clock_identity=MASTER, domain=1, sequence_id=seq
                    )
                ),
                DLT_EN10MB,
                ts,
            )
        stats.finalize(3.0)
        # No sequence/timing/protocol errors from cross-domain mixing.
        self.assertEqual(stats.sync_error_count, 0)
        self.assertEqual(stats.sync_timing_error_count, 0)
        self.assertEqual(stats.pdelay_error_count, 0)
        self.assertEqual(stats.clocks[MASTER].domains, {0, 1})
        self.assertEqual(stats.clock_records[(0, MASTER)].last_sequence[SYNC], 2)
        self.assertEqual(stats.clock_records[(1, MASTER)].last_sequence[SYNC], 101)
        # Domain number inconsistency is reported by header-field check.
        self.assertEqual(stats.header_inconsistent_clock_count, 1)


class AnnounceTests(unittest.TestCase):
    def _announce(self, ts, seq=0, domain=0, clock=MASTER, port=1, version=2,
                  log_interval=0, gm=None, steps=0, time_source=0xA0,
                  msg_len_pad=64):
        payload = bytearray(ptp_payload(
            ANNOUNCE, clock_identity=clock, domain=domain, sequence_id=seq,
            port_number=port, version=version,
        ))
        payload = bytearray(payload.ljust(msg_len_pad, b"\x00"))
        payload[33] = log_interval & 0xFF
        body = 34
        gm_id = MASTER if gm is None else gm
        payload[body + 19:body + 27] = gm_id
        payload[body + 27:body + 29] = steps.to_bytes(2, "big")
        payload[body + 29] = time_source
        return ethernet_frame(bytes(payload)), ts

    def test_announce_interval_ok_and_counts(self):
        stats = PtpStats()
        for i, ts in enumerate([1.0, 2.0, 3.0]):
            frame, t = self._announce(ts, seq=i)
            stats.add_frame(frame, DLT_EN10MB, t)
        stats.finalize(4.0)
        self.assertEqual(stats.announce_count, 3)
        self.assertEqual(stats.announce_interval_count, 2)
        self.assertEqual(stats.announce_timing_error_count, 0)
        self.assertEqual(stats.announce_protocol_error_count, 0)
        self.assertEqual(stats.clocks[MASTER].tx[ANNOUNCE], 3)

    def test_announce_interval_bad(self):
        stats = PtpStats()
        for i, ts in enumerate([1.0, 2.5, 3.5]):
            frame, t = self._announce(ts, seq=i, log_interval=0)
            stats.add_frame(frame, DLT_EN10MB, t)
        stats.finalize(4.0)
        self.assertEqual(stats.announce_timing_error_count, 1)

    def test_announce_version_mismatch_cross_checked(self):
        stats = PtpStats()
        # v2 sync establishes baseline
        stats.add_frame(
            ethernet_frame(
                ptp_payload(SYNC, clock_identity=MASTER, domain=0, sequence_id=1)
            ),
            DLT_EN10MB,
            1.0,
        )
        # announce with bad version is seen by header/announce analyzers
        bad = bytearray(
            ptp_payload(
                ANNOUNCE, clock_identity=MASTER, domain=0, sequence_id=2, version=1
            )
        )
        bad = bytearray(bad.ljust(64, b"\x00"))
        bad[33] = 0
        stats.add_frame(ethernet_frame(bytes(bad)), DLT_EN10MB, 2.0)
        stats.finalize(3.0)
        self.assertGreaterEqual(stats.announce_protocol_error_count, 1)
        # header cross-check flags version inconsistency for same clock identity
        self.assertGreaterEqual(stats.header_field_mismatch_count, 1)

    def test_announce_field_change_reported(self):
        stats = PtpStats()
        f1, t1 = self._announce(1.0, seq=0, gm=MASTER, steps=0, time_source=0xA0)
        f2, t2 = self._announce(2.0, seq=1, gm=OTHER, steps=1, time_source=0x90)
        stats.add_frame(f1, DLT_EN10MB, t1)
        stats.add_frame(f2, DLT_EN10MB, t2)
        stats.finalize(3.0)
        self.assertGreaterEqual(stats.announce_protocol_error_count, 1)

    def test_announce_rx_tx_counts(self):
        stats = PtpStats()
        # MASTER transmits, OTHER also transmits -> each sees other's as RX
        for i, ts in enumerate([1.0, 2.0]):
            f, t = self._announce(ts, seq=i, clock=MASTER)
            stats.add_frame(f, DLT_EN10MB, t)
        f, t = self._announce(1.5, seq=0, clock=OTHER)
        stats.add_frame(f, DLT_EN10MB, t)
        stats.finalize(3.0)
        self.assertEqual(stats.clocks[MASTER].tx[ANNOUNCE], 2)
        self.assertEqual(stats.rx_count(stats.clocks[MASTER], ANNOUNCE), 1)
        self.assertEqual(stats.clocks[OTHER].tx[ANNOUNCE], 1)
        self.assertEqual(stats.rx_count(stats.clocks[OTHER], ANNOUNCE), 2)

    def test_announce_multidomain_isolated(self):
        stats = PtpStats()
        # same clock/port but different domains: independent intervals
        for i, ts in enumerate([1.0, 2.0]):
            f, t = self._announce(ts, seq=i, domain=0, clock=MASTER)
            stats.add_frame(f, DLT_EN10MB, t)
        for i, ts in enumerate([10.0, 11.0]):
            f, t = self._announce(ts, seq=i, domain=1, clock=MASTER)
            stats.add_frame(f, DLT_EN10MB, t)
        stats.finalize(12.0)
        self.assertEqual(stats.announce_timing_error_count, 0)
        # domain inconsistency is reported by header per-clock check (expected)
        self.assertEqual(stats.announce_protocol_error_count, 0)


class PdelayMeasurementTests(unittest.TestCase):
    def _req(self, seq, ts, domain=0, clock=MASTER, port=1):
        return ethernet_frame(
            ptp_payload(
                PDELAY_REQ,
                clock_identity=clock,
                domain=domain,
                sequence_id=seq,
                port_number=port,
            )
        ), ts

    def _resp(self, seq, ts, *, domain=0, clock=OTHER, port=2,
              requester=MASTER, requester_port=1, two_step=True,
              receipt_ns=5_000_000_000, correction_raw=0):
        flags = PTP_FLAG_TWO_STEP if two_step else 0
        return ethernet_frame(
            ptp_payload(
                PDELAY_RESP,
                clock_identity=clock,
                domain=domain,
                sequence_id=seq,
                port_number=port,
                flags=flags,
                correction_raw=correction_raw,
                requesting_clock_identity=requester,
                requesting_port_number=requester_port,
                origin_timestamp_ns=receipt_ns,
            )
        ), ts

    def _follow_up(self, seq, ts, *, domain=0, clock=OTHER, port=2,
                   requester=MASTER, requester_port=1,
                   origin_ns=5_000_100_000):
        return ethernet_frame(
            ptp_payload(
                PDELAY_RESP_FOLLOW_UP,
                clock_identity=clock,
                domain=domain,
                sequence_id=seq,
                port_number=port,
                requesting_clock_identity=requester,
                requesting_port_number=requester_port,
                origin_timestamp_ns=origin_ns,
            )
        ), ts

    def test_two_step_exchange_estimates_delay(self):
        stats = PtpStats()
        for frame, ts in (
            self._req(0, 1.0),
            self._resp(0, 1.001),
            self._follow_up(0, 1.0011),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(2.0)

        measurements = stats.pdelay_measurements
        self.assertEqual(len(measurements), 1)
        m = measurements[0]
        self.assertEqual(m.sequence_id, 0)
        self.assertEqual(m.requester_clock_identity, MASTER)
        self.assertEqual(m.responder_clock_identity, OTHER)
        self.assertTrue(m.two_step)
        # (t4-t1)=1 ms, turnaround (t3-t2)=0.1 ms -> 0.45 ms
        self.assertAlmostEqual(m.propagation_delay_ns, 450_000.0, places=1)
        self.assertIsNone(m.neighbor_rate_ratio)

    def test_rate_ratio_between_consecutive_exchanges(self):
        stats = PtpStats()
        for frame, ts in (
            self._req(0, 1.0),
            self._resp(0, 1.001, receipt_ns=5_000_000_000),
            self._follow_up(0, 1.0011, origin_ns=5_000_100_000),
            self._req(1, 2.0),
            self._resp(1, 2.001, receipt_ns=6_000_002_000),
            self._follow_up(1, 2.0011, origin_ns=6_000_102_000),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(3.0)

        measurements = stats.pdelay_measurements
        self.assertEqual(len(measurements), 2)
        self.assertIsNone(measurements[0].neighbor_rate_ratio)
        self.assertAlmostEqual(
            measurements[1].neighbor_rate_ratio, 1.000002, places=9
        )
        # Measured values are available on the stats object.
        self.assertEqual(len(stats.pdelay_measurements_for(MASTER)), 2)
        self.assertEqual(stats.pdelay_measurements_for(OTHER), [])

    def test_one_step_uses_correction_field(self):
        stats = PtpStats()
        correction_ns = 100_000
        for frame, ts in (
            self._req(0, 1.0),
            self._resp(
                0,
                1.001,
                two_step=False,
                correction_raw=correction_ns * 65536,
            ),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(2.0)

        measurements = stats.pdelay_measurements
        self.assertEqual(len(measurements), 1)
        self.assertFalse(measurements[0].two_step)
        self.assertAlmostEqual(
            measurements[0].propagation_delay_ns, 450_000.0, places=1
        )

    def test_sub_microsecond_delay_with_accurate_timestamps(self):
        stats = PtpStats()
        for frame, ts in (
            self._req(0, 1.0),
            self._resp(0, 1.000001, receipt_ns=5_000_000_000),
            self._follow_up(0, 1.000002, origin_ns=5_000_000_200),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(2.0)

        measurements = stats.pdelay_measurements
        self.assertEqual(len(measurements), 1)
        m = measurements[0]
        self.assertAlmostEqual(m.propagation_delay_ns, 400.0, places=1)
        self.assertEqual(m.round_trip_ns, 1_000)
        self.assertEqual(m.turnaround_ns, 200)

    def test_two_step_without_follow_up_is_not_measured(self):
        stats = PtpStats()
        for frame, ts in (self._req(0, 1.0), self._resp(0, 1.001)):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(2.0)
        self.assertEqual(stats.pdelay_measurements, [])

    def test_measurements_isolated_per_domain(self):
        stats = PtpStats()
        for domain in (0, 1):
            for frame, ts in (
                self._req(0, 1.0 + domain * 10, domain=domain),
                self._resp(0, 1.001 + domain * 10, domain=domain, port=2),
                self._follow_up(
                    0, 1.0011 + domain * 10, domain=domain, port=2
                ),
            ):
                stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(20.0)

        measurements = stats.pdelay_measurements
        self.assertEqual(len(measurements), 2)
        self.assertEqual(
            sorted(m.domain for m in measurements), [0, 1]
        )
        self.assertAlmostEqual(
            measurements[0].propagation_delay_ns, 450_000.0, places=1
        )
        self.assertAlmostEqual(
            measurements[1].propagation_delay_ns, 450_000.0, places=1
        )

    def test_measurement_callback_fires_per_exchange(self):
        seen = []
        stats = PtpStats(on_pdelay_measurement=seen.append)
        for frame, ts in (
            self._req(0, 1.0),
            self._resp(0, 1.001),
            self._follow_up(0, 1.0011),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].sequence_id, 0)


class SyncOffsetTests(unittest.TestCase):
    def _sync(self, ts, seq, *, domain=0, clock=MASTER, port=1, two_step=True):
        flags = PTP_FLAG_TWO_STEP if two_step else 0
        return ethernet_frame(
            ptp_payload(
                SYNC,
                clock_identity=clock,
                domain=domain,
                sequence_id=seq,
                port_number=port,
                flags=flags,
            )
        ), ts

    def _follow_up(self, ts, seq, origin_ns, *, domain=0, clock=MASTER,
                   port=1, correction_raw=0):
        return ethernet_frame(
            ptp_payload(
                FOLLOW_UP,
                clock_identity=clock,
                domain=domain,
                sequence_id=seq,
                port_number=port,
                correction_raw=correction_raw,
                origin_timestamp_ns=origin_ns,
            )
        ), ts

    def _pdelay_exchange(self, stats, base_ts):
        # requester MASTER -> responder OTHER, 400 ns delay.
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_REQ,
                    clock_identity=MASTER,
                    sequence_id=0,
                )
            ),
            DLT_EN10MB,
            base_ts,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_RESP,
                    clock_identity=OTHER,
                    sequence_id=0,
                    port_number=2,
                    flags=PTP_FLAG_TWO_STEP,
                    requesting_clock_identity=MASTER,
                    requesting_port_number=1,
                    origin_timestamp_ns=5_000_000_000,
                )
            ),
            DLT_EN10MB,
            base_ts + 0.000001,
        )
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    PDELAY_RESP_FOLLOW_UP,
                    clock_identity=OTHER,
                    sequence_id=0,
                    port_number=2,
                    requesting_clock_identity=MASTER,
                    requesting_port_number=1,
                    origin_timestamp_ns=5_000_000_200,
                )
            ),
            DLT_EN10MB,
            base_ts + 0.000002,
        )

    def test_raw_offset_without_path_delay(self):
        stats = PtpStats()
        for frame, ts in (
            self._sync(10.000001, 0),
            self._follow_up(10.001, 0, 10_000_000_000),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(11.0)

        offsets = stats.sync_offsets
        self.assertEqual(len(offsets), 1)
        self.assertEqual(offsets[0].raw_offset_ns, 1_000.0)
        self.assertEqual(offsets[0].offset_ns, 1_000.0)
        self.assertFalse(offsets[0].path_delay_used)

    def test_offset_subtracts_path_delay(self):
        stats = PtpStats()
        self._pdelay_exchange(stats, 1.0)
        self.assertEqual(
            stats.pdelay_measurements[0].propagation_delay_ns, 400.0
        )
        for frame, ts in (
            self._sync(10.0000009, 0),
            self._follow_up(10.001, 0, 10_000_000_000),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(11.0)

        measurement = stats.sync_offsets[0]
        self.assertEqual(measurement.raw_offset_ns, 900.0)
        self.assertEqual(measurement.path_delay_ns, 400.0)
        self.assertEqual(measurement.offset_ns, 500.0)
        self.assertTrue(measurement.path_delay_used)

    def test_offset_ignores_path_delay_measured_later(self):
        stats = PtpStats()
        for frame, ts in (
            self._sync(10.0000009, 0),
            self._follow_up(10.001, 0, 10_000_000_000),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        self._pdelay_exchange(stats, 20.0)
        stats.finalize(21.0)

        measurement = stats.sync_offsets[0]
        self.assertFalse(measurement.path_delay_used)
        self.assertEqual(measurement.offset_ns, 900.0)

    def test_offset_subtracts_correction(self):
        stats = PtpStats()
        for frame, ts in (
            self._sync(10.000001, 0),
            self._follow_up(
                10.001,
                0,
                10_000_000_000,
                correction_raw=100 * 65536,  # 100 ns
            ),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(11.0)
        self.assertEqual(stats.sync_offsets[0].offset_ns, 900.0)

    def test_one_step_sync_offset_without_follow_up(self):
        stats = PtpStats()
        frame = ethernet_frame(
            ptp_payload(
                SYNC,
                clock_identity=MASTER,
                sequence_id=0,
                origin_timestamp_ns=10_000_000_000,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, 10.000001)
        stats.finalize(11.0)

        offsets = stats.sync_offsets
        self.assertEqual(len(offsets), 1)
        self.assertEqual(offsets[0].raw_offset_ns, 1_000.0)
        self.assertEqual(offsets[0].offset_ns, 1_000.0)
        self.assertFalse(offsets[0].path_delay_used)
        self.assertEqual(stats.sync[MASTER].two_step_syncs, 0)
        self.assertEqual(stats.sync[MASTER].timing_errors, [])

    def test_one_step_sync_offset_subtracts_path_delay_and_correction(self):
        stats = PtpStats()
        self._pdelay_exchange(stats, 1.0)
        frame = ethernet_frame(
            ptp_payload(
                SYNC,
                clock_identity=MASTER,
                sequence_id=0,
                correction_raw=100 * 65536,  # 100 ns
                origin_timestamp_ns=10_000_000_000,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, 10.000001)
        stats.finalize(11.0)

        measurement = stats.sync_offsets[0]
        self.assertEqual(measurement.raw_offset_ns, 900.0)
        self.assertEqual(measurement.path_delay_ns, 400.0)
        self.assertEqual(measurement.offset_ns, 500.0)
        self.assertTrue(measurement.path_delay_used)

    def test_one_step_sync_origin_interval_checked(self):
        stats = PtpStats()
        for seq, ts, origin in (
            (0, 1.0, 1_000_000_000),
            (1, 1.125, 1_125_000_000),
        ):
            frame = ethernet_frame(
                ptp_payload(
                    SYNC,
                    clock_identity=MASTER,
                    sequence_id=seq,
                    origin_timestamp_ns=origin,
                )
            )
            stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(2.0)

        state = stats.sync[MASTER]
        self.assertEqual(state.origin_interval_checks, 1)
        self.assertEqual(state.timing_errors, [])
        self.assertEqual(len(stats.sync_offsets), 2)

    def test_offset_callback(self):
        seen = []
        stats = PtpStats(on_sync_offset=seen.append)
        for frame, ts in (
            self._sync(1.000001, 0),
            self._follow_up(1.001, 0, 1_000_000_000),
        ):
            stats.add_frame(frame, DLT_EN10MB, ts)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].offset_ns, 1_000.0)

    def test_offset_domain_isolation(self):
        stats = PtpStats()
        for domain in (0, 1):
            for frame, ts in (
                self._sync(10.000001 + domain * 10, 0, domain=domain),
                self._follow_up(
                    10.001 + domain * 10,
                    0,
                    10_000_000_000 + domain * 10_000_000_000,
                    domain=domain,
                ),
            ):
                stats.add_frame(frame, DLT_EN10MB, ts)
        stats.finalize(30.0)

        offsets = stats.sync_offsets
        self.assertEqual(len(offsets), 2)
        self.assertEqual(sorted(m.domain for m in offsets), [0, 1])
        self.assertEqual(offsets[0].offset_ns, 1_000.0)
        self.assertEqual(offsets[1].offset_ns, 1_000.0)

    def test_no_offset_without_follow_up_timestamp(self):
        stats = PtpStats()
        stats.add_frame(self._sync(1.0, 0)[0], DLT_EN10MB, 1.0)
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    FOLLOW_UP,
                    clock_identity=MASTER,
                    sequence_id=0,
                )
            ),
            DLT_EN10MB,
            1.001,
        )
        stats.finalize(2.0)
        self.assertEqual(stats.sync_offsets, [])


class TimingTests(unittest.TestCase):
    def _add(
        self,
        stats: PtpStats,
        source: bytes,
        message_type: int,
        sequence_id: int,
        timestamp: float,
        *,
        flags: int = 0,
        requester: Optional[bytes] = None,
        origin_timestamp_ns: Optional[int] = None,
    ) -> None:
        frame = ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=source,
                sequence_id=sequence_id,
                flags=flags,
                requesting_clock_identity=requester,
                origin_timestamp_ns=origin_timestamp_ns,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, timestamp)

    def test_sync_interval_ok(self) -> None:
        stats = PtpStats()
        for index, timestamp in enumerate((1.0, 1.125, 1.25)):
            self._add(stats, MASTER, SYNC, index, timestamp)
        state = stats.sync[MASTER]
        self.assertEqual(state.interval_checks, 2)
        self.assertEqual(state.timing_errors, [])

    def test_sync_interval_gap(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 0, 1.0)
        self._add(stats, MASTER, SYNC, 1, 1.3)
        errors = stats.sync[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_interval")
        self.assertEqual(errors[0].expected, SYNC_INTERVAL)
        self.assertAlmostEqual(errors[0].actual or 0.0, 0.3)
        self.assertEqual(errors[0].tolerance, INTERVAL_TOLERANCE)

    def test_pdelay_interval_ok(self) -> None:
        stats = PtpStats()
        for index, timestamp in enumerate((1.0, 2.0, 3.0)):
            self._add(stats, MASTER, PDELAY_REQ, index, timestamp)
        state = stats.pdelay[MASTER]
        self.assertEqual(state.interval_checks, 2)
        self.assertEqual(state.timing_errors, [])

    def test_pdelay_interval_gap(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, PDELAY_REQ, 0, 1.0)
        self._add(stats, MASTER, PDELAY_REQ, 1, 2.5)
        errors = stats.pdelay[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_interval")
        self.assertEqual(errors[0].expected, PDELAY_INTERVAL)
        self.assertAlmostEqual(errors[0].actual or 0.0, 1.5)

    def test_sync_two_step_follow_up_ok(self) -> None:
        stats = PtpStats()
        self._add(
            stats, MASTER, SYNC, 5, 1.0, flags=PTP_FLAG_TWO_STEP
        )
        self._add(stats, MASTER, FOLLOW_UP, 5, 1.005)
        state = stats.sync[MASTER]
        self.assertEqual(state.two_step_syncs, 1)
        self.assertEqual(state.two_step_followups, 1)
        self.assertEqual(state.timing_errors, [])
        self.assertEqual(stats.sync_timing_error_count, 0)

    def test_sync_two_step_follow_up_late(self) -> None:
        stats = PtpStats()
        self._add(
            stats, MASTER, SYNC, 5, 1.0, flags=PTP_FLAG_TWO_STEP
        )
        self._add(stats, MASTER, FOLLOW_UP, 5, 1.020)
        errors = stats.sync[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_follow_up")
        self.assertEqual(errors[0].expected, FOLLOW_UP_TIMEOUT)
        self.assertAlmostEqual(errors[0].actual or 0.0, 0.020)

    def test_sync_two_step_follow_up_missing(self) -> None:
        stats = PtpStats()
        self._add(
            stats, MASTER, SYNC, 5, 1.0, flags=PTP_FLAG_TWO_STEP
        )
        stats.finalize(1.020)
        errors = stats.sync[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_follow_up")
        self.assertIsNone(errors[0].actual)
        stats.finalize(2.0)
        self.assertEqual(len(stats.sync[MASTER].timing_errors), 1)

    def test_sync_one_step_has_no_follow_up_requirement(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 5, 1.0)
        self._add(stats, MASTER, FOLLOW_UP, 5, 1.020)
        self.assertEqual(stats.sync[MASTER].two_step_syncs, 0)
        self.assertEqual(stats.sync[MASTER].timing_errors, [])

    def test_sync_two_step_boundary(self) -> None:
        stats = PtpStats()
        self._add(
            stats, MASTER, SYNC, 5, 1.0, flags=PTP_FLAG_TWO_STEP
        )
        self._add(stats, MASTER, FOLLOW_UP, 5, 1.010)
        self.assertEqual(stats.sync[MASTER].timing_errors, [])

    def test_follow_up_origin_interval_ok(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 0, 1.0)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            0,
            1.001,
            origin_timestamp_ns=1_000_000_000_000,
        )
        self._add(stats, MASTER, SYNC, 1, 1.125)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            1,
            1.126,
            origin_timestamp_ns=1_000_125_000_000,
        )

        state = stats.sync[MASTER]
        self.assertEqual(state.origin_interval_checks, 1)
        self.assertEqual(state.timing_errors, [])
        self.assertEqual(stats.sync_origin_interval_count, 1)
        self.assertEqual(stats.sync_origin_error_count, 0)

    def test_follow_up_origin_interval_gap(self) -> None:
        stats = PtpStats()
        self._add(stats, MASTER, SYNC, 0, 1.0)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            0,
            1.001,
            origin_timestamp_ns=1_000_000_000_000,
        )
        self._add(stats, MASTER, SYNC, 1, 1.125)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            1,
            1.126,
            origin_timestamp_ns=1_000_250_000_000,
        )

        errors = stats.sync[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_follow_up_origin")
        self.assertEqual(errors[0].expected, SYNC_INTERVAL)
        self.assertAlmostEqual(errors[0].actual or 0.0, 0.250)
        self.assertEqual(errors[0].tolerance, INTERVAL_TOLERANCE)
        self.assertEqual(stats.sync_origin_error_count, 1)

    def test_follow_up_origin_interval_wrap(self) -> None:
        stats = PtpStats()
        wrap = (1 << 48) * 1_000_000_000
        self._add(stats, MASTER, SYNC, 0, 1.0)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            0,
            1.001,
            origin_timestamp_ns=wrap - 50_000_000,
        )
        self._add(stats, MASTER, SYNC, 1, 1.125)
        self._add(
            stats,
            MASTER,
            FOLLOW_UP,
            1,
            1.126,
            origin_timestamp_ns=75_000_000,
        )

        state = stats.sync[MASTER]
        self.assertEqual(state.origin_interval_checks, 1)
        self.assertEqual(state.timing_errors, [])

    def test_pdelay_two_step_follow_up_ok(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            7,
            1.0,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
        )
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 7, 1.005,
                  requester=MASTER)
        state = stats.pdelay_two_step[SLAVE]
        self.assertEqual(state.responses, 1)
        self.assertEqual(state.followups, 1)
        self.assertEqual(state.errors, [])
        self.assertEqual(stats.pdelay_timing_error_count, 0)

    def test_pdelay_two_step_follow_up_late(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            7,
            1.0,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
        )
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 7, 1.020,
                  requester=MASTER)
        errors = stats.pdelay_two_step[SLAVE].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_follow_up")
        self.assertAlmostEqual(errors[0].actual or 0.0, 0.020)

    def test_pdelay_two_step_follow_up_missing(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            7,
            1.0,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
        )
        stats.finalize(1.020)
        errors = stats.pdelay_two_step[SLAVE].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_follow_up")
        self.assertIsNone(errors[0].actual)

    def test_pdelay_two_step_requires_same_clock(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            7,
            1.0,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
        )
        self._add(stats, OTHER, PDELAY_RESP_FOLLOW_UP, 7, 1.005,
                  requester=MASTER)
        self.assertEqual(stats.pdelay_two_step[SLAVE].errors, [])
        stats.finalize(1.020)
        errors = stats.pdelay_two_step[SLAVE].errors
        self.assertEqual(len(errors), 1)
        self.assertIsNone(errors[0].actual)

    def test_pdelay_one_step_has_no_follow_up_requirement(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            7,
            1.0,
            requester=MASTER,
        )
        self._add(stats, SLAVE, PDELAY_RESP_FOLLOW_UP, 7, 1.020,
                  requester=MASTER)
        self.assertNotIn(SLAVE, stats.pdelay_two_step)

    def test_pdelay_request_receipt_interval_ok(self) -> None:
        stats = PtpStats()
        for index, seconds in enumerate((1000, 1001, 1002)):
            self._add(
                stats,
                SLAVE,
                PDELAY_RESP,
                index,
                1.0 + index,
                requester=MASTER,
                origin_timestamp_ns=seconds * 1_000_000_000,
            )

        state = stats.pdelay_timestamps[SLAVE]
        self.assertEqual(state.request_receipt_checks, 2)
        self.assertEqual(state.errors, [])
        self.assertEqual(
            stats.pdelay_request_receipt_interval_count, 2
        )
        self.assertEqual(stats.pdelay_request_receipt_error_count, 0)

    def test_pdelay_request_receipt_interval_gap(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            0,
            1.0,
            requester=MASTER,
            origin_timestamp_ns=1_000_000_000_000,
        )
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            1,
            2.0,
            requester=MASTER,
            origin_timestamp_ns=1_001_500_000_000,
        )

        errors = stats.pdelay_timestamps[SLAVE].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_request_receipt")
        self.assertEqual(errors[0].expected, PDELAY_INTERVAL)
        self.assertAlmostEqual(errors[0].actual or 0.0, 1.5)

    def test_pdelay_response_origin_interval_ok(self) -> None:
        stats = PtpStats()
        for index, seconds in enumerate((1000, 1001, 1002)):
            self._add(
                stats,
                SLAVE,
                PDELAY_RESP_FOLLOW_UP,
                index,
                1.0 + index,
                requester=MASTER,
                origin_timestamp_ns=seconds * 1_000_000_000,
            )

        state = stats.pdelay_timestamps[SLAVE]
        self.assertEqual(state.response_origin_checks, 2)
        self.assertEqual(state.errors, [])
        self.assertEqual(
            stats.pdelay_response_origin_interval_count, 2
        )
        self.assertEqual(stats.pdelay_response_origin_error_count, 0)

    def test_pdelay_response_origin_interval_gap(self) -> None:
        stats = PtpStats()
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP_FOLLOW_UP,
            0,
            1.0,
            requester=MASTER,
            origin_timestamp_ns=1_000_000_000_000,
        )
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP_FOLLOW_UP,
            1,
            2.0,
            requester=MASTER,
            origin_timestamp_ns=1_001_500_000_000,
        )

        errors = stats.pdelay_timestamps[SLAVE].errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_response_origin")
        self.assertAlmostEqual(errors[0].actual or 0.0, 1.5)
        self.assertEqual(stats.pdelay_timestamp_error_count, 1)

    def test_pdelay_timestamp_progression_wrap(self) -> None:
        stats = PtpStats()
        wrap = (1 << 48) * 1_000_000_000
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            0,
            1.0,
            requester=MASTER,
            origin_timestamp_ns=wrap - 400_000_000,
        )
        self._add(
            stats,
            SLAVE,
            PDELAY_RESP,
            1,
            2.0,
            requester=MASTER,
            origin_timestamp_ns=600_000_000,
        )

        state = stats.pdelay_timestamps[SLAVE]
        self.assertEqual(state.request_receipt_checks, 1)
        self.assertEqual(state.errors, [])


class HeaderFieldTests(unittest.TestCase):
    def _add(
        self,
        stats: PtpStats,
        timestamp: float,
        *,
        clock: bytes = MASTER,
        major_sdo_id: int = 0,
        minor_version: int = 0,
        domain: int = 0,
        version: int = 2,
        message_type: int = 0,
        sequence_id: int = 0,
    ) -> None:
        frame = ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=clock,
                sequence_id=sequence_id,
                domain=domain,
                version=version,
                minor_version=minor_version,
                transport_specific=major_sdo_id,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, timestamp)

    def test_consistent_fields(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, sequence_id=1)
        self._add(stats, 1.25, sequence_id=2)

        state = stats.header_fields[MASTER]
        self.assertEqual(state.messages, 3)
        self.assertEqual(state.mismatches, [])
        self.assertEqual(stats.header_field_mismatch_count, 0)

    def test_major_sdo_id_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, major_sdo_id=1)

        state = stats.header_fields[MASTER]
        self.assertEqual(len(state.mismatches), 1)
        self.assertEqual(state.mismatches[0].field, "majorSdoId")
        self.assertEqual(state.mismatches[0].expected, 0)
        self.assertEqual(state.mismatches[0].actual, 1)

    def test_minor_version_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, minor_version=1)
        state = stats.header_fields[MASTER]
        self.assertEqual(len(state.mismatches), 1)
        self.assertEqual(state.mismatches[0].field, "minorVersionPtp")

    def test_domain_number_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, domain=1)
        state = stats.header_fields[MASTER]
        self.assertEqual(len(state.mismatches), 1)
        self.assertEqual(state.mismatches[0].field, "domainNumber")
        self.assertEqual(state.mismatches[0].actual, 1)

    def test_version_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, version=1)
        state = stats.header_fields[MASTER]
        self.assertEqual(len(state.mismatches), 1)
        self.assertEqual(state.mismatches[0].field, "versionPTP")
        self.assertEqual(state.mismatches[0].actual, 1)
        self.assertEqual(stats.unsupported_version, 1)
        self.assertEqual(stats.header_field_mismatch_count, 1)

    def test_repeated_mismatch_recorded_once(self) -> None:
        stats = PtpStats()
        self._add(stats, 1.0)
        self._add(stats, 1.125, domain=1)
        self._add(stats, 1.25, domain=2)
        state = stats.header_fields[MASTER]
        self.assertEqual(len(state.mismatches), 1)
        self.assertEqual(state.mismatches[0].actual, 1)

    def test_domain_filter_limits_header_tracking(self) -> None:
        stats = PtpStats(domains={0})
        self._add(stats, 1.0, domain=0)
        self._add(stats, 1.125, domain=1, sequence_id=1)

        state = stats.header_fields[MASTER]
        self.assertEqual(state.messages, 1)
        self.assertEqual(state.mismatches, [])
        self.assertEqual(stats.filtered_domain, 1)


class PerPortAndProtocolTests(unittest.TestCase):
    def _add(
        self,
        stats: PtpStats,
        message_type: int,
        sequence_id: int,
        timestamp: float,
        *,
        clock: bytes = MASTER,
        port: int = 1,
        flags: int = 0,
        requester: Optional[bytes] = None,
        requester_port: int = 1,
        origin_timestamp_ns: Optional[int] = None,
    ) -> None:
        frame = ethernet_frame(
            ptp_payload(
                message_type,
                clock_identity=clock,
                port_number=port,
                sequence_id=sequence_id,
                flags=flags,
                requesting_clock_identity=requester,
                requesting_port_number=requester_port,
                origin_timestamp_ns=origin_timestamp_ns,
            )
        )
        stats.add_frame(frame, DLT_EN10MB, timestamp)

    def test_sync_sequence_is_per_port(self) -> None:
        stats = PtpStats()
        self._add(stats, SYNC, 0, 1.0, port=1)
        self._add(stats, SYNC, 0, 1.0, port=2)
        self._add(stats, SYNC, 1, 1.125, port=1)
        self._add(stats, SYNC, 1, 1.125, port=2)

        state = stats.sync[MASTER]
        self.assertEqual(state.errors, [])
        self.assertEqual(state.interval_checks, 2)

    def test_pdelay_request_sequence_is_per_port(self) -> None:
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 0, 1.0, port=1)
        self._add(stats, PDELAY_REQ, 0, 1.0, port=2)
        self._add(stats, PDELAY_REQ, 1, 2.0, port=1)
        self._add(stats, PDELAY_REQ, 1, 2.0, port=2)

        state = stats.pdelay[MASTER]
        self.assertEqual(state.errors, [])
        self.assertEqual(state.interval_checks, 2)

    def test_pdelay_requires_full_requester_port_identity(self) -> None:
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 5, 1.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            5,
            1.001,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=2,
        )
        self.assertEqual(stats.pdelay[MASTER].responses, 0)
        self.assertEqual(stats.pdelay_unmatched_responses, 1)

        self._add(
            stats,
            PDELAY_RESP,
            5,
            1.002,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=1,
        )
        self.assertEqual(stats.pdelay[MASTER].responses, 1)
        self.assertEqual(stats.pdelay[MASTER].errors, [])

    def test_pdelay_peer_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 0, 1.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            0,
            1.001,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=1,
        )
        self._add(stats, PDELAY_REQ, 1, 2.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            1,
            2.001,
            clock=OTHER,
            port=1,
            requester=MASTER,
            requester_port=1,
        )

        errors = stats.pdelay[MASTER].protocol_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "peer_mismatch")

    def test_sync_unexpected_follow_up(self) -> None:
        stats = PtpStats()
        self._add(stats, SYNC, 5, 1.0, flags=0)
        self._add(stats, FOLLOW_UP, 5, 1.001)
        errors = stats.sync[MASTER].protocol_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "unexpected_follow_up")
        self.assertEqual(stats.passed, False)

    def test_pdelay_unexpected_follow_up(self) -> None:
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 5, 1.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            5,
            1.001,
            clock=SLAVE,
            port=1,
            flags=0,
            requester=MASTER,
            requester_port=1,
        )
        self._add(
            stats,
            PDELAY_RESP_FOLLOW_UP,
            5,
            1.002,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=1,
        )
        errors = stats.pdelay[MASTER].protocol_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "unexpected_follow_up")

    def test_pdelay_follow_up_source_mismatch(self) -> None:
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 5, 1.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            5,
            1.001,
            clock=SLAVE,
            port=1,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
            requester_port=1,
        )
        self._add(
            stats,
            PDELAY_RESP_FOLLOW_UP,
            5,
            1.002,
            clock=SLAVE,
            port=2,
            requester=MASTER,
            requester_port=1,
        )
        errors = stats.pdelay[MASTER].protocol_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "follow_up_source")

    def test_pdelay_follow_up_timestamp_order(self) -> None:
        receipt_ns = 1_000_000_000_000
        stats = PtpStats()
        self._add(stats, PDELAY_REQ, 5, 1.0, port=1)
        self._add(
            stats,
            PDELAY_RESP,
            5,
            1.001,
            clock=SLAVE,
            port=1,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
            requester_port=1,
            origin_timestamp_ns=receipt_ns,
        )
        self._add(
            stats,
            PDELAY_RESP_FOLLOW_UP,
            5,
            1.002,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=1,
            origin_timestamp_ns=receipt_ns + 4_000_000,
        )

        self.assertEqual(stats.pdelay[MASTER].protocol_errors, [])

        bad = PtpStats()
        self._add(bad, PDELAY_REQ, 5, 1.0, port=1)
        self._add(
            bad,
            PDELAY_RESP,
            5,
            1.001,
            clock=SLAVE,
            port=1,
            flags=PTP_FLAG_TWO_STEP,
            requester=MASTER,
            requester_port=1,
            origin_timestamp_ns=receipt_ns,
        )
        self._add(
            bad,
            PDELAY_RESP_FOLLOW_UP,
            5,
            1.002,
            clock=SLAVE,
            port=1,
            requester=MASTER,
            requester_port=1,
            origin_timestamp_ns=receipt_ns + 20_000_000,
        )

        errors = bad.pdelay[MASTER].protocol_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_timestamp_order")

    def test_configurable_timing_parameters(self) -> None:
        stats = PtpStats(
            sync_interval=1.0,
            pdelay_interval=2.0,
            follow_up_timeout=0.020,
            tolerance=0.10,
            auto_interval=False,
        )
        self._add(stats, SYNC, 0, 1.000, flags=PTP_FLAG_TWO_STEP)
        self._add(
            stats,
            FOLLOW_UP,
            0,
            1.015,
            origin_timestamp_ns=1_000_000_000_000,
        )
        self._add(stats, SYNC, 1, 2.000, flags=PTP_FLAG_TWO_STEP)
        self._add(
            stats,
            FOLLOW_UP,
            1,
            2.015,
            origin_timestamp_ns=1_001_000_000_000,
        )
        self._add(stats, PDELAY_REQ, 0, 3.0)
        self._add(stats, PDELAY_REQ, 1, 5.0)

        self.assertEqual(stats.sync[MASTER].errors, [])
        self.assertEqual(stats.sync[MASTER].timing_errors, [])
        self.assertEqual(stats.pdelay[MASTER].errors, [])
        self.assertEqual(stats.pdelay[MASTER].timing_errors, [])
        self.assertTrue(stats.passed)


if __name__ == "__main__":
    unittest.main()


class MessageSanityTests(unittest.TestCase):
    def _add(self, stats, message_type, sequence, timestamp, clock=MASTER, **kwargs):
        stats.add_frame(
            ethernet_frame(
                ptp_payload(
                    message_type,
                    clock_identity=clock,
                    sequence_id=sequence,
                    **kwargs,
                )
            ),
            DLT_EN10MB,
            timestamp,
        )

    def test_fixed_length_mismatch_reported(self):
        stats = PtpStats()
        # Sync declared (and captured) as 54 bytes instead of 44.
        self._add(
            stats,
            0,
            0,
            1.0,
            flags=0x0200,
            body_length=20,
            message_length=54,
        )
        self.assertEqual(stats.message_length_error_count, 1)
        state = next(iter(stats.message_sanity.values()))
        self.assertEqual(state.length_errors[0].kind, "message_length")
        self.assertIn("54 != expected 44", state.length_errors[0].describe())

    def test_follow_up_tlv_length_allowed(self):
        stats = PtpStats()
        self._add(
            stats,
            8,
            0,
            1.0,
            body_length=42,
            message_length=76,
            origin_timestamp_ns=1_000_000_000,
        )
        self.assertEqual(stats.message_length_error_count, 0)

    def test_announce_short_length_reported(self):
        stats = PtpStats()
        payload = bytearray(
            ptp_payload(11, clock_identity=MASTER, sequence_id=0)
        )
        payload = bytearray(payload.ljust(60, b"\x00"))
        payload[2:4] = (60).to_bytes(2, "big")
        stats.add_frame(ethernet_frame(bytes(payload)), DLT_EN10MB, 1.0)
        self.assertEqual(stats.message_length_error_count, 1)

    def test_signaling_minimum_length(self):
        stats = PtpStats()
        self._add(stats, 12, 0, 1.0, body_length=6, message_length=40)
        self.assertEqual(stats.message_length_error_count, 1)
        stats2 = PtpStats()
        self._add(stats2, 12, 0, 1.0, body_length=10, message_length=44)
        self.assertEqual(stats2.message_length_error_count, 0)

    def test_correction_field_limit(self):
        stats = PtpStats()
        self._add(
            stats,
            0,
            0,
            1.0,
            correction_raw=2_000_000_000 * 65536,  # 2 s
        )
        self.assertEqual(stats.correction_error_count, 1)
        error = next(iter(stats.message_sanity.values())).correction_errors[0]
        self.assertEqual(error.kind, "correction_range")
        self.assertIn("exceeds sanity limit", error.describe())

    def test_correction_field_limit_is_configurable(self):
        stats = PtpStats(correction_limit_ns=1_000.0)
        self._add(
            stats,
            0,
            0,
            1.0,
            correction_raw=2_000 * 65536,  # 2 us
        )
        self.assertEqual(stats.correction_error_count, 1)

    def test_sanity_errors_count_as_check_failures(self):
        stats = PtpStats()
        self._add(
            stats,
            0,
            0,
            1.0,
            body_length=20,
            message_length=54,
        )
        self.assertFalse(stats.passed)
        self.assertEqual(stats.total_check_errors, 1)


class NegativeDeltaTests(unittest.TestCase):
    def _add(self, stats, message_type, sequence, timestamp, **kwargs):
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
            timestamp,
        )

    def test_sync_origin_backwards_is_not_a_wrap(self):
        stats = PtpStats()
        self._add(stats, 0, 0, 1.0, flags=0x0200)
        self._add(stats, 8, 0, 1.001, origin_timestamp_ns=5_000_000_000)
        self._add(stats, 0, 1, 1.125, flags=0x0200)
        self._add(stats, 8, 1, 1.126, origin_timestamp_ns=4_900_000_000)

        errors = [
            error
            for state in stats.sync_by_domain.values()
            for error in state.timing_errors
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "sync_follow_up_origin_negative")
        self.assertAlmostEqual(errors[0].actual or 0.0, -0.1, places=9)
        self.assertIn("not a 48-bit wrap", errors[0].describe())

    def test_legitimate_wrap_still_accepted(self):
        stats = PtpStats()
        wrap = (1 << 48) * 1_000_000_000
        self._add(stats, 0, 0, 1.0, flags=0x0200)
        self._add(
            stats,
            8,
            0,
            1.001,
            origin_timestamp_ns=wrap - 50_000_000,
        )
        self._add(stats, 0, 1, 1.125, flags=0x0200)
        self._add(stats, 8, 1, 1.126, origin_timestamp_ns=75_000_000)
        for state in stats.sync_by_domain.values():
            self.assertEqual(state.timing_errors, [])

    def test_pdelay_request_receipt_backwards(self):
        stats = PtpStats()
        self._add(stats, 2, 0, 1.0, clock=OTHER)
        self._add(
            stats,
            3,
            0,
            1.001,
            clock=MASTER,
            port_number=2,
            flags=0x0200,
            requesting_clock_identity=OTHER,
            requesting_port_number=1,
            origin_timestamp_ns=5_000_000_000,
        )
        self._add(stats, 2, 1, 2.0, clock=OTHER)
        self._add(
            stats,
            3,
            1,
            2.001,
            clock=MASTER,
            port_number=2,
            flags=0x0200,
            requesting_clock_identity=OTHER,
            requesting_port_number=1,
            origin_timestamp_ns=4_800_000_000,
        )
        errors = [
            error
            for state in stats.pdelay_analyzer.timestamps.values()
            for error in state.errors
        ]
        self.assertTrue(
            any(
                error.kind == "pdelay_request_receipt_negative"
                for error in errors
            )
        )

    def test_pdelay_origin_before_receipt(self):
        stats = PtpStats()
        self._add(stats, 2, 0, 1.0, clock=OTHER)
        self._add(
            stats,
            3,
            0,
            1.001,
            clock=MASTER,
            port_number=2,
            flags=0x0200,
            requesting_clock_identity=OTHER,
            requesting_port_number=1,
            origin_timestamp_ns=5_000_000_000,
        )
        self._add(
            stats,
            10,
            0,
            1.002,
            clock=MASTER,
            port_number=2,
            requesting_clock_identity=OTHER,
            requesting_port_number=1,
            origin_timestamp_ns=4_900_000_000,
        )
        errors = [
            error
            for state in stats.pdelay_analyzer.timestamps.values()
            for error in state.errors
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_origin_before_receipt")
        self.assertIn("precedes requestReceiptTimestamp", errors[0].describe())
        # No bogus propagation-delay value is emitted from backwards timestamps.
        measurements = stats.pdelay_measurements
        self.assertTrue(
            all(m.propagation_delay_ns is None for m in measurements)
        )


class AutoIntervalTests(unittest.TestCase):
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

    def test_sync_interval_detected_from_log_interval(self):
        stats = PtpStats()
        for index, ts in enumerate((1.0, 1.25, 1.5)):
            self._add(
                stats,
                SYNC,
                index,
                ts,
                flags=PTP_FLAG_TWO_STEP,
                log_message_interval=-2,
            )
            self._add(
                stats,
                FOLLOW_UP,
                index,
                ts + 0.001,
                origin_timestamp_ns=int(ts * 1_000_000_000),
                log_message_interval=-2,
            )
        stats.finalize(2.0)

        state = stats.sync[MASTER]
        self.assertEqual(state.timing_errors, [])
        self.assertEqual(state.interval_checks, 2)
        self.assertEqual(state.interval_by_port[1], 0.25)
        self.assertEqual(
            state.interval_source_by_port[1], "logMessageInterval"
        )
        self.assertEqual(state.interval_log_by_port[1], -2)

    def test_sync_interval_checked_against_detected_value(self):
        stats = PtpStats()
        for index, ts in enumerate((1.0, 1.125)):
            self._add(
                stats,
                SYNC,
                index,
                ts,
                flags=PTP_FLAG_TWO_STEP,
                log_message_interval=-2,  # advertises 250 ms
            )
        stats.finalize(2.0)
        errors = [
            error
            for error in stats.sync[MASTER].timing_errors
            if error.kind == "sync_interval"
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].expected, 0.25)

    def test_pdelay_interval_detected_from_log_interval(self):
        stats = PtpStats()
        for index, ts in enumerate((2.0, 2.5, 3.0)):
            self._add(
                stats,
                PDELAY_REQ,
                index,
                ts,
                log_message_interval=-1,  # advertises 500 ms
            )
        stats.finalize(4.0)
        state = stats.pdelay[MASTER]
        self.assertEqual(state.timing_errors, [])
        self.assertEqual(state.interval_checks, 2)
        self.assertEqual(state.interval_by_port[1], 0.5)
        self.assertEqual(
            state.interval_source_by_port[1], "logMessageInterval"
        )

    def test_pdelay_interval_checked_against_detected_value(self):
        stats = PtpStats()
        for index, ts in enumerate((2.0, 3.0)):
            self._add(
                stats,
                PDELAY_REQ,
                index,
                ts,
                log_message_interval=-1,
            )
        stats.finalize(4.0)
        errors = stats.pdelay[MASTER].timing_errors
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].kind, "pdelay_interval")
        self.assertEqual(errors[0].expected, 0.5)

    def test_unusable_log_interval_falls_back_to_config(self):
        stats = PtpStats()
        for index, ts in enumerate((1.0, 1.125)):
            self._add(
                stats,
                SYNC,
                index,
                ts,
                flags=PTP_FLAG_TWO_STEP,
                log_message_interval=0x7F,
            )
        stats.finalize(2.0)
        state = stats.sync[MASTER]
        self.assertEqual(
            [
                error
                for error in state.timing_errors
                if error.kind == "sync_interval"
            ],
            [],
        )
        self.assertEqual(state.interval_by_port[1], 0.125)
        self.assertEqual(state.interval_source_by_port[1], "config")

    def test_no_auto_interval_uses_configured_value(self):
        stats = PtpStats(sync_interval=0.125, auto_interval=False)
        for index, ts in enumerate((1.0, 1.25)):
            self._add(
                stats,
                SYNC,
                index,
                ts,
                flags=PTP_FLAG_TWO_STEP,
                log_message_interval=-2,
            )
        stats.finalize(2.0)
        errors = [
            error
            for error in stats.sync[MASTER].timing_errors
            if error.kind == "sync_interval"
        ]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].expected, 0.125)

    def test_interval_change_transition_is_not_flagged(self):
        stats = PtpStats()
        entries = (
            (0, 1.0, -3),
            (1, 1.125, -3),
            (2, 1.375, -2),  # interval change from 125 ms to 250 ms
            (3, 1.625, -2),
        )
        for sequence, ts, log_interval in entries:
            self._add(
                stats,
                SYNC,
                sequence,
                ts,
                flags=PTP_FLAG_TWO_STEP,
                log_message_interval=log_interval,
            )
        stats.finalize(2.0)
        self.assertEqual(
            [
                error
                for error in stats.sync[MASTER].timing_errors
                if error.kind == "sync_interval"
            ],
            [],
        )

    def test_responder_timestamp_checks_use_requester_interval(self):
        stats = PtpStats()
        for index, ts in enumerate((1.0, 1.5)):
            self._add(
                stats,
                PDELAY_REQ,
                index,
                ts,
                log_message_interval=-1,  # 500 ms
            )
            self._add(
                stats,
                PDELAY_RESP,
                index,
                ts + 0.001,
                clock=OTHER,
                port_number=2,
                flags=PTP_FLAG_TWO_STEP,
                requesting_clock_identity=MASTER,
                requesting_port_number=1,
                origin_timestamp_ns=5_000_000_000 + index * 500_000_000,
            )
            self._add(
                stats,
                PDELAY_RESP_FOLLOW_UP,
                index,
                ts + 0.002,
                clock=OTHER,
                port_number=2,
                requesting_clock_identity=MASTER,
                requesting_port_number=1,
                origin_timestamp_ns=(
                    5_000_000_200 + index * 500_000_000
                ),
            )
        stats.finalize(3.0)

        timestamps = next(iter(stats.pdelay_analyzer.timestamps.values()))
        self.assertEqual(timestamps.errors, [])
        self.assertEqual(timestamps.request_receipt_checks, 1)
        self.assertEqual(timestamps.interval_by_port[2], 0.5)

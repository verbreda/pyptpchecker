"""Tests for the libpcap binding and capture-file reading."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pyptpchecker.pcap import (
    DLT_EN10MB,
    DLT_LINUX_SLL,
    DLT_LINUX_SLL2,
    Capture,
    EndOfCapture,
    PcapError,
    libpcap_version,
    list_interfaces,
)
from pyptpchecker.ptp import PtpStats, default_ptp_filter
from tests.helpers import (
    ETHERTYPE_IPV4,
    MASTER,
    ethernet_frame,
    ptp_payload,
    sll2_frame,
    sll_frame,
    write_pcap,
    write_pcapng,
)


def _read_all(capture: Capture):
    packets = []
    while True:
        try:
            packet = capture.next_packet()
        except EndOfCapture:
            break
        if packet is not None:
            packets.append(packet)
    return packets


class CaptureFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)

    def test_libpcap_version(self) -> None:
        version = libpcap_version()
        self.assertIn("libpcap", version.lower())

    def test_missing_file(self) -> None:
        with self.assertRaises(PcapError):
            Capture.open_offline(str(self.directory / "missing.pcap"))

    def test_read_ethernet_pcap(self) -> None:
        path = self.directory / "traffic.pcap"
        frames = [
            ethernet_frame(ptp_payload(0, clock_identity=MASTER)),
            ethernet_frame(
                ptp_payload(11, clock_identity=MASTER), vlan_tags=(100,)
            ),
            ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4),
            ethernet_frame(
                ptp_payload(1, clock_identity=MASTER), vlan_tags=(200, 100)
            ),
        ]
        write_pcap(path, frames)

        with Capture.open_offline(str(path)) as capture:
            self.assertTrue(capture.offline)
            self.assertEqual(capture.linktype, DLT_EN10MB)
            self.assertEqual(capture.datalink_name, "EN10MB")
            packets = _read_all(capture)

        self.assertEqual(len(packets), 4)
        self.assertGreater(packets[1].timestamp, packets[0].timestamp)
        self.assertEqual(packets[0].wire_len, len(frames[0]))

    def test_default_filter_matches_plain_and_vlan_ptp(self) -> None:
        path = self.directory / "filter.pcap"
        frames = [
            ethernet_frame(ptp_payload(0)),
            ethernet_frame(ptp_payload(0), vlan_tags=(100,)),
            ethernet_frame(ptp_payload(0), vlan_tags=(200, 100)),
            ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4),
        ]
        write_pcap(path, frames)

        with Capture.open_offline(str(path)) as capture:
            capture.set_filter(default_ptp_filter(DLT_EN10MB) or "")
            packets = _read_all(capture)

        self.assertEqual(len(packets), 3)

    def test_invalid_filter(self) -> None:
        path = self.directory / "invalid.pcap"
        write_pcap(path, [ethernet_frame(ptp_payload(0))])
        with Capture.open_offline(str(path)) as capture:
            with self.assertRaises(PcapError):
                capture.set_filter("this is not a filter")

    def test_default_filter_across_linktypes(self) -> None:
        builders = {
            DLT_EN10MB: ethernet_frame,
            DLT_LINUX_SLL: sll_frame,
            DLT_LINUX_SLL2: sll2_frame,
        }
        tag_sets = [(), (100,), (200, 100), (300, 200, 100)]

        for linktype, builder in builders.items():
            with self.subTest(linktype=linktype):
                path = self.directory / f"tags-{linktype}.pcap"
                frames = [
                    builder(ptp_payload(0), vlan_tags=tags) for tags in tag_sets
                ]
                frames.append(
                    builder(b"\x00" * 32, ethertype=ETHERTYPE_IPV4)
                )
                write_pcap(path, frames, linktype=linktype)

                expression = default_ptp_filter(linktype)
                self.assertIsNotNone(expression)
                with Capture.open_offline(str(path)) as capture:
                    capture.set_filter(expression or "")
                    packets = _read_all(capture)

                self.assertEqual(len(packets), len(tag_sets))

    def test_linux_sll2_pcap(self) -> None:
        path = self.directory / "cooked.pcap"
        frames = [
            sll2_frame(ptp_payload(0, clock_identity=MASTER)),
            sll2_frame(ptp_payload(11, clock_identity=MASTER), vlan_tags=(100,)),
            sll2_frame(
                ptp_payload(1, clock_identity=MASTER), vlan_tags=(200, 100)
            ),
        ]
        write_pcap(path, frames, linktype=DLT_LINUX_SLL2)

        stats = PtpStats()
        with Capture.open_offline(str(path)) as capture:
            self.assertEqual(capture.datalink_name, "LINUX_SLL2")
            for packet in _read_all(capture):
                stats.add_frame(
                packet.data,
                capture.linktype,
                packet.timestamp,
                packet.timestamp_ns,
            )

        self.assertEqual(stats.ptp_messages, 3)
        self.assertEqual(stats.non_ptp, 0)
        self.assertEqual(stats.malformed, 0)

    def test_read_pcapng(self) -> None:
        path = self.directory / "traffic.pcapng"
        frames = [
            ethernet_frame(ptp_payload(0, clock_identity=MASTER)),
            ethernet_frame(ptp_payload(11, clock_identity=MASTER), vlan_tags=(100,)),
            ethernet_frame(b"\x00" * 28, ethertype=ETHERTYPE_IPV4),
        ]
        write_pcapng(path, frames)

        stats = PtpStats()
        with Capture.open_offline(str(path)) as capture:
            self.assertEqual(capture.linktype, DLT_EN10MB)
            packets = _read_all(capture)

        self.assertEqual(len(packets), 3)
        for packet in packets:
            stats.add_frame(
                packet.data,
                capture.linktype,
                packet.timestamp,
                packet.timestamp_ns,
            )
        self.assertEqual(stats.ptp_messages, 2)
        self.assertEqual(stats.non_ptp, 1)

    def test_interface_listing_is_available(self) -> None:
        interfaces = list_interfaces()
        self.assertIsInstance(interfaces, list)
        for interface in interfaces:
            self.assertTrue(interface.name)


if __name__ == "__main__":
    unittest.main()

"""Tests for the libpcap binding and capture-file reading."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


class _FakeLib:
    """Minimal stand-in for the libpcap CDLL used by Capture.open_live()."""

    def __init__(
        self,
        *,
        adapter: bool = True,
        hiprec: bool = True,
        nano: bool = True,
    ) -> None:
        self.adapter = adapter
        self.hiprec = hiprec
        self.nano = nano
        self.calls = []
        self.chosen = 0
        self.closed = False

    def pcap_create(self, device, errbuf):
        self.calls.append("create")
        return 1

    def pcap_set_snaplen(self, handle, value):
        self.calls.append(("snaplen", value))
        return 0

    def pcap_set_promisc(self, handle, value):
        return 0

    def pcap_set_timeout(self, handle, value):
        return 0

    def pcap_set_tstamp_precision(self, handle, precision):
        self.calls.append(("precision", precision))
        return 0 if self.nano else -12

    def pcap_set_tstamp_type(self, handle, tstamp_type):
        self.calls.append(("tstamp_type", tstamp_type))
        if tstamp_type == 3 and not self.adapter:
            return 3  # PCAP_WARNING_TSTAMP_TYPE_NOTSUP
        if tstamp_type == 2 and not self.hiprec:
            return 3
        self.chosen = tstamp_type
        return 0

    def pcap_activate(self, handle):
        return 0

    def pcap_geterr(self, handle):
        return b""

    def pcap_statustostr(self, status):
        return b"timestamp type not supported"

    def pcap_datalink(self, handle):
        return 1

    def pcap_get_tstamp_precision(self, handle):
        return 1 if self.nano else 0

    def pcap_get_tstamp_type(self, handle):
        return self.chosen

    def pcap_close(self, handle):
        self.closed = True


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

    def test_live_requests_adapter_timestamps_and_nano(self) -> None:
        fake = _FakeLib()
        with mock.patch("pyptpchecker.pcap.libpcap", return_value=fake):
            capture = Capture.open_live("eth0")
        self.assertIn("create", fake.calls)
        self.assertIn(("tstamp_type", 3), fake.calls)
        self.assertIn(("precision", 1), fake.calls)
        self.assertEqual(capture.tstamp_type, 3)
        self.assertEqual(capture.tstamp_type_name, "adapter")
        self.assertEqual(capture.tstamp_precision_name, "ns")
        self.assertFalse(capture.tstamp_fallback)

    def test_live_falls_back_to_hiprec_host_timestamps(self) -> None:
        fake = _FakeLib(adapter=False)
        with mock.patch("pyptpchecker.pcap.libpcap", return_value=fake):
            capture = Capture.open_live("eth0")
        self.assertIn(("tstamp_type", 3), fake.calls)
        self.assertIn(("tstamp_type", 2), fake.calls)
        self.assertEqual(capture.tstamp_type, 2)
        self.assertEqual(capture.tstamp_type_name, "host-hiprec")
        self.assertTrue(capture.tstamp_fallback)

    def test_live_falls_back_to_default_host_timestamps(self) -> None:
        fake = _FakeLib(adapter=False, hiprec=False)
        with mock.patch("pyptpchecker.pcap.libpcap", return_value=fake):
            capture = Capture.open_live("eth0")
        self.assertEqual(capture.tstamp_type, 0)
        self.assertEqual(capture.tstamp_type_name, "host")
        self.assertTrue(capture.tstamp_fallback)

    def test_live_keeps_microsecond_precision_when_nano_unsupported(self) -> None:
        fake = _FakeLib(adapter=False, nano=False)
        with mock.patch("pyptpchecker.pcap.libpcap", return_value=fake):
            capture = Capture.open_live("eth0")
        self.assertEqual(capture.tstamp_precision, 0)
        self.assertEqual(capture.tstamp_precision_name, "us")

    def test_live_uses_pcap_open_live_without_pcap_create(self) -> None:
        class OldLib:
            def __init__(self) -> None:
                self.calls = []

            def pcap_open_live(self, device, snaplen, promisc, timeout, errbuf):
                self.calls.append("open_live")
                return 1

            def pcap_datalink(self, handle):
                return 1

            def pcap_geterr(self, handle):
                return b""

            def pcap_close(self, handle):
                pass

        fake = OldLib()
        with mock.patch("pyptpchecker.pcap.libpcap", return_value=fake):
            capture = Capture.open_live("eth0")
        self.assertIn("open_live", fake.calls)
        self.assertEqual(capture.tstamp_type, -1)
        self.assertEqual(capture.tstamp_type_name, "n/a")

    def test_interface_listing_is_available(self) -> None:
        interfaces = list_interfaces()
        self.assertIsInstance(interfaces, list)
        for interface in interfaces:
            self.assertTrue(interface.name)


if __name__ == "__main__":
    unittest.main()

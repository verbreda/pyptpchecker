"""Small ctypes binding for the parts of libpcap used by pyptpchecker.

The binding is intentionally limited to live capture, savefile reading,
BPF filtering and interface enumeration.  It avoids any third-party
dependency while still using the real libpcap library.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from dataclasses import dataclass
from typing import List, Optional

PCAP_ERRBUF_SIZE = 256
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF

# pcap timestamp precision (pcap_set_tstamp_precision / get).
PCAP_TSTAMP_PRECISION_MICRO = 0
PCAP_TSTAMP_PRECISION_NANO = 1

# Data link types (values reported by pcap_datalink()).
DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW = 12
DLT_LOOP = 108
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

_LINKTYPE_NAMES = {
    DLT_NULL: "NULL",
    DLT_EN10MB: "EN10MB",
    101: "RAW",
    DLT_RAW: "RAW",
    DLT_LOOP: "LOOP",
    DLT_LINUX_SLL: "LINUX_SLL",
    DLT_LINUX_SLL2: "LINUX_SLL2",
    105: "IEEE802_11",
    127: "IEEE802_11_RADIOTAP",
    228: "IPV4",
    229: "IPV6",
    276: "LINUX_SLL2",
}


def linktype_name(linktype: int) -> str:
    """Return a human readable name for a libpcap data link type."""

    return _LINKTYPE_NAMES.get(linktype, f"DLT_{linktype}")


class PcapError(RuntimeError):
    """Raised when libpcap reports an error."""


class EndOfCapture(Exception):
    """Raised when an offline capture file has been completely read."""


@dataclass(frozen=True)
class Packet:
    """A single packet returned by libpcap."""

    timestamp: float
    data: bytes
    wire_len: int
    # Exact capture timestamp in integers; ``timestamp`` is a float convenience
    # view that cannot represent nanosecond precision at epoch-scale seconds.
    timestamp_ns: int = 0


@dataclass(frozen=True)
class Interface:
    """A capture interface as reported by pcap_findalldevs()."""

    name: str
    description: str = ""


class _Timeval(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
    ]


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("ts", _Timeval),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class _BpfProgram(ctypes.Structure):
    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.c_void_p),
    ]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint),
]


_library: Optional[ctypes.CDLL] = None


def _load_library() -> ctypes.CDLL:
    candidates: List[str] = []

    discovered = ctypes.util.find_library("pcap")
    if discovered:
        candidates.append(discovered)

    if os.name == "nt":
        candidates.extend(["wpcap.dll", "Packet.dll"])
    else:
        candidates.extend(
            [
                "libpcap.so.1",
                "libpcap.so.0.8",
                "libpcap.so",
                "libpcap.dylib",
            ]
        )

    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            return ctypes.CDLL(candidate)
        except OSError:
            continue

    raise PcapError(
        "libpcap could not be loaded. Install it first "
        "(Debian/Ubuntu: 'sudo apt install libpcap0.8', "
        "Fedora: 'sudo dnf install libpcap', macOS: ships with the OS)."
    )


def _bind(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.pcap_lib_version.argtypes = []
    lib.pcap_lib_version.restype = ctypes.c_char_p

    lib.pcap_open_offline.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_open_offline.restype = ctypes.c_void_p

    # Nanosecond timestamp precision (libpcap >= 1.5) lets sub-microsecond
    # Pdelay estimates use the full resolution of nano captures.  Keep the
    # plain microsecond API as a fallback for older libraries.
    try:
        lib.pcap_open_offline_with_tstamp_precision.argtypes = [
            ctypes.c_char_p,
            ctypes.c_uint,
            ctypes.c_char_p,
        ]
        lib.pcap_open_offline_with_tstamp_precision.restype = ctypes.c_void_p
        lib.pcap_get_tstamp_precision.argtypes = [ctypes.c_void_p]
        lib.pcap_get_tstamp_precision.restype = ctypes.c_int
    except AttributeError:
        pass

    lib.pcap_open_live.argtypes = [
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_char_p,
    ]
    lib.pcap_open_live.restype = ctypes.c_void_p

    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None

    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_next_ex.restype = ctypes.c_int

    lib.pcap_datalink.argtypes = [ctypes.c_void_p]
    lib.pcap_datalink.restype = ctypes.c_int

    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p

    lib.pcap_compile.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_BpfProgram),
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint32,
    ]
    lib.pcap_compile.restype = ctypes.c_int

    lib.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BpfProgram)]
    lib.pcap_setfilter.restype = ctypes.c_int

    lib.pcap_freecode.argtypes = [ctypes.POINTER(_BpfProgram)]
    lib.pcap_freecode.restype = None

    lib.pcap_findalldevs.argtypes = [
        ctypes.POINTER(ctypes.POINTER(_PcapIf)),
        ctypes.c_char_p,
    ]
    lib.pcap_findalldevs.restype = ctypes.c_int

    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
    lib.pcap_freealldevs.restype = None

    return lib


def libpcap() -> ctypes.CDLL:
    """Load and bind libpcap once."""

    global _library
    if _library is None:
        _library = _bind(_load_library())
    return _library


def libpcap_version() -> str:
    """Return the libpcap version string."""

    raw = libpcap().pcap_lib_version()
    return raw.decode("utf-8", "replace") if raw else "unknown"


def _errbuf_text(errbuf: ctypes.Array) -> str:
    return errbuf.value.decode("utf-8", "replace") or "unknown error"


class Capture:
    """An open libpcap handle for a live interface or a savefile."""

    def __init__(
        self,
        handle: int,
        lib: ctypes.CDLL,
        source: str,
        offline: bool,
    ) -> None:
        self._handle = handle
        self._lib = lib
        self.source = source
        self.offline = offline
        self._closed = False
        self.linktype = lib.pcap_datalink(handle)
        # 0 = microseconds, 1 = nanoseconds (pcap timestamp precision).
        self.tstamp_precision = 0
        if hasattr(lib, "pcap_get_tstamp_precision"):
            self.tstamp_precision = lib.pcap_get_tstamp_precision(handle)

    @classmethod
    def open_offline(cls, path: str) -> "Capture":
        """Open a pcap or pcapng savefile for reading."""

        lib = libpcap()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = None
        if hasattr(lib, "pcap_open_offline_with_tstamp_precision"):
            handle = lib.pcap_open_offline_with_tstamp_precision(
                os.fsencode(path), PCAP_TSTAMP_PRECISION_NANO, errbuf
            )
        if not handle:
            # Fall back to microsecond precision on older libpcap; an error
            # from the nanosecond call is re-tried with the plain opener so
            # real open failures still report a useful message.
            errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
            handle = lib.pcap_open_offline(os.fsencode(path), errbuf)
        if not handle:
            raise PcapError(
                f"cannot open capture file {path!r}: {_errbuf_text(errbuf)}"
            )
        return cls(handle, lib, os.fspath(path), True)

    @classmethod
    def open_live(
        cls,
        device: str,
        snaplen: int = 65535,
        promisc: bool = True,
        timeout_ms: int = 500,
    ) -> "Capture":
        """Open a live capture on an interface."""

        lib = libpcap()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = lib.pcap_open_live(
            os.fsencode(device),
            int(snaplen),
            1 if promisc else 0,
            int(timeout_ms),
            errbuf,
        )
        if not handle:
            raise PcapError(f"cannot open interface {device!r}: {_errbuf_text(errbuf)}")
        return cls(handle, lib, os.fspath(device), False)

    @property
    def datalink_name(self) -> str:
        return linktype_name(self.linktype)

    def error(self) -> str:
        """Return the last libpcap error message for this handle."""

        raw = self._lib.pcap_geterr(self._handle)
        return raw.decode("utf-8", "replace") if raw else ""

    def set_filter(self, expression: str) -> None:
        """Install a BPF capture filter, raising PcapError on failure."""

        if not expression or not expression.strip():
            raise PcapError("capture filter must not be empty")

        program = _BpfProgram()
        result = self._lib.pcap_compile(
            self._handle,
            ctypes.byref(program),
            expression.encode("utf-8"),
            1,
            PCAP_NETMASK_UNKNOWN,
        )
        if result != 0:
            reason = self.error() or "unknown error"
            raise PcapError(f"invalid capture filter {expression!r}: {reason}")

        try:
            result = self._lib.pcap_setfilter(self._handle, ctypes.byref(program))
            if result != 0:
                reason = self.error() or "unknown error"
                raise PcapError(
                    f"cannot install capture filter {expression!r}: {reason}"
                )
        finally:
            self._lib.pcap_freecode(ctypes.byref(program))

    def next_packet(self) -> Optional[Packet]:
        """Return the next packet, or ``None`` when the read timed out.

        Offline captures raise :class:`EndOfCapture` at end of file.
        """

        header = ctypes.POINTER(_PcapPkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        result = self._lib.pcap_next_ex(
            self._handle,
            ctypes.byref(header),
            ctypes.byref(data),
        )

        if result == 1:
            if not header:
                raise PcapError("libpcap returned a packet without a header")
            captured_len = header.contents.caplen
            payload = ctypes.string_at(data, captured_len) if captured_len else b""
            if self.tstamp_precision == PCAP_TSTAMP_PRECISION_NANO:
                timestamp_ns = (
                    header.contents.ts.tv_sec * 1_000_000_000
                    + header.contents.ts.tv_usec
                )
            else:
                timestamp_ns = (
                    header.contents.ts.tv_sec * 1_000_000_000
                    + header.contents.ts.tv_usec * 1_000
                )
            return Packet(
                timestamp=timestamp_ns / 1_000_000_000.0,
                data=payload,
                wire_len=header.contents.len,
                timestamp_ns=timestamp_ns,
            )
        if result == 0:
            return None
        if result == -2:
            raise EndOfCapture()
        raise PcapError(self.error() or f"pcap_next_ex() failed with status {result}")

    def close(self) -> None:
        if not self._closed:
            self._lib.pcap_close(self._handle)
            self._closed = True

    def __enter__(self) -> "Capture":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def list_interfaces() -> List[Interface]:
    """Return the interfaces libpcap can capture from."""

    lib = libpcap()
    errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
    devices = ctypes.POINTER(_PcapIf)()

    if lib.pcap_findalldevs(ctypes.byref(devices), errbuf) != 0:
        raise PcapError(f"cannot list capture interfaces: {_errbuf_text(errbuf)}")

    result: List[Interface] = []
    try:
        node = devices
        while node:
            entry = node.contents
            name = entry.name.decode("utf-8", "replace") if entry.name else ""
            description = (
                entry.description.decode("utf-8", "replace")
                if entry.description
                else ""
            )
            if name:
                result.append(Interface(name=name, description=description))
            node = entry.next
    finally:
        lib.pcap_freealldevs(devices)

    return result

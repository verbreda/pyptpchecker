"""Command line interface for pyptpchecker."""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
import traceback
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from . import __version__
from .config import AnalysisConfig
from .pcap import (
    PCAP_TSTAMP_ADAPTER,
    PCAP_TSTAMP_HOST,
    PCAP_TSTAMP_HOST_HIPREC,
    PCAP_TSTAMP_HOST_LOWPREC,
    Capture,
    EndOfCapture,
    PcapError,
    libpcap_version,
    list_interfaces,
)
from .ptp import PtpStats, default_ptp_filter
from .render import (
    Palette,
    dumps,
    format_diagnostics,
    format_pdelay_measurement,
    format_results,
    format_summary,
    format_sync_offset,
    format_table,
    stats_as_dict,
)

PROGRAM = "pyptpchecker"

# --tstamp-type name -> libpcap timestamp type (None = adapter then fallback).
TSTAMP_TYPES = {
    "auto": None,
    "adapter": PCAP_TSTAMP_ADAPTER,
    "host": PCAP_TSTAMP_HOST,
    "host-hiprec": PCAP_TSTAMP_HOST_HIPREC,
    "host-lowprec": PCAP_TSTAMP_HOST_LOWPREC,
}


def _non_negative_int(text: str) -> int:
    try:
        value = int(text, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {text!r}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError("value must be zero or greater")
    return value


def _positive_int(text: str) -> int:
    value = _non_negative_int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return value


def _non_negative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {text!r}") from exc
    if value < 0:
        raise argparse.ArgumentTypeError("value must be zero or greater")
    return value


def _positive_float(text: str) -> float:
    value = _non_negative_float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be greater than zero")
    return value


def _percentage(text: str) -> float:
    value = _non_negative_float(text)
    if value > 100:
        raise argparse.ArgumentTypeError("percentage must be between 0 and 100")
    return value


def _domain_list(text: str) -> Set[int]:
    domains: Set[int] = set()
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            value = int(chunk, 0)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid PTP domain: {chunk!r}") from exc
        if not 0 <= value <= 255:
            raise argparse.ArgumentTypeError("PTP domain must be between 0 and 255")
        domains.add(value)
    if not domains:
        raise argparse.ArgumentTypeError("PTP domain list must not be empty")
    return domains


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description=(
            "Inspect layer-2 PTP (gPTP / IEEE 1588-2008) traffic using libpcap. "
            "Reads a capture file or performs a live capture, then reports every "
            "clockIdentity seen together with TX/RX counts, last sequence numbers, "
            "common-header field consistency, Sync/Pdelay sequence checks, "
            "two-step follow-up timing, nominal transmission intervals and "
            "Sync/Pdelay timestamp progression."
        ),
        epilog=(
            "examples:\n"
            "  pyptpchecker -l\n"
            "  sudo pyptpchecker -i eth0\n"
            "  pyptpchecker -r capture.pcapng\n"
            "  pyptpchecker -r capture.pcap --domain 0 --json\n"
            "\n"
            "Live capture normally requires root or CAP_NET_RAW.\n"
            "Only PTPv2 frames carried directly in Ethernet (EtherType 0x88F7)\n"
            "are supported; PTP over UDP is not parsed.  Validation covers\n"
            "802.1AS/gPTP and the peer-delay (Pdelay) mechanism; E2E\n"
            "Delay_Req/Delay_Resp messages are displayed but not checked.\n"
            "TX counts messages sent by a clock; RX counts messages of the same\n"
            "type seen from other clocks in the capture."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "-i",
        "--interface",
        metavar="IFACE",
        help="perform a live capture on IFACE (use -l to list interfaces)",
    )
    source.add_argument(
        "-r",
        "--read",
        metavar="FILE",
        help="read packets from a pcap or pcapng capture file",
    )

    parser.add_argument(
        "-l",
        "--list-interfaces",
        action="store_true",
        help="list capture interfaces and exit",
    )
    parser.add_argument(
        "-c",
        "--count",
        metavar="N",
        type=_non_negative_int,
        default=0,
        help="stop after N counted PTP messages (default: until EOF or Ctrl-C)",
    )
    parser.add_argument(
        "-d",
        "--domain",
        metavar="DOMAIN",
        type=_domain_list,
        action="append",
        help="only count this PTP domain (0-255; repeatable or comma separated)",
    )
    parser.add_argument(
        "-f",
        "--filter",
        metavar="EXPR",
        help=(
            "use this BPF capture filter instead of the default PTP-only filter "
            "(non-PTP frames are ignored by the parser)"
        ),
    )
    parser.add_argument(
        "--snaplen",
        metavar="N",
        type=_positive_int,
        default=65535,
        help="live capture snapshot length in bytes (default: 65535)",
    )
    parser.add_argument(
        "--no-promisc",
        action="store_true",
        help="do not enable promiscuous mode for live capture",
    )
    parser.add_argument(
        "--tstamp-type",
        choices=sorted(TSTAMP_TYPES),
        default="auto",
        help=(
            "live capture timestamp source: auto tries NIC/adapter timestamps "
            "then hi-res host timestamps; adapter forces NIC timestamps; "
            "host/host-hiprec/host-lowprec force host clocks (default: auto)"
        ),
    )
    parser.add_argument(
        "--timeout",
        metavar="MS",
        type=_positive_int,
        default=500,
        help="live capture read timeout in milliseconds (default: 500)",
    )
    parser.add_argument(
        "--interval",
        metavar="SECONDS",
        type=_non_negative_float,
        default=1.0,
        help=(
            "live display refresh interval; 0 disables intermediate "
            "updates (default: 1.0)"
        ),
    )
    parser.add_argument(
        "--sync-interval",
        metavar="SECONDS",
        type=_positive_float,
        default=0.125,
        help=(
            "fallback Sync interval when logMessageInterval is unusable "
            "(default: 0.125)"
        ),
    )
    parser.add_argument(
        "--pdelay-interval",
        metavar="SECONDS",
        type=_positive_float,
        default=1.0,
        help=(
            "fallback Pdelay_Req interval when logMessageInterval is unusable "
            "(default: 1.0)"
        ),
    )
    parser.add_argument(
        "--no-auto-interval",
        action="store_true",
        help=(
            "use --sync-interval/--pdelay-interval instead of the intervals "
            "advertised in logMessageInterval"
        ),
    )
    parser.add_argument(
        "--follow-up-timeout",
        metavar="MS",
        type=_positive_float,
        default=10.0,
        help="two-step Follow_Up timeout in milliseconds (default: 10)",
    )
    parser.add_argument(
        "--tolerance",
        metavar="PERCENT",
        type=_percentage,
        default=25.0,
        help="allowed timing deviation as a percentage (default: 25)",
    )
    parser.add_argument(
        "--max-correction",
        metavar="SECONDS",
        type=_positive_float,
        default=1.0,
        help=(
            "flag correctionField values larger than this in magnitude "
            "(default: 1.0 s)"
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 1 if any check fails",
    )
    parser.add_argument(
        "--results",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "print the end-of-run pass/fail checklist (default: on; use "
            "--no-results for the one-line summary)"
        ),
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help=(
            "show every error and dump raw counters, per-scope state and "
            "measurement timestamps for diagnosis"
        ),
    )
    parser.add_argument(
        "--show-pdelay",
        action="store_true",
        help=(
            "print the estimated propagation delay and rate ratio for each "
            "completed Pdelay_Req/Pdelay_Resp/Pdelay_Resp_Follow_Up exchange"
        ),
    )
    parser.add_argument(
        "--show-offset",
        action="store_true",
        help=(
            "print the estimated slave-master clock offset for each matched "
            "Sync/Follow_Up pair"
        ),
    )
    parser.add_argument(
        "-j",
        "--json",
        action="store_true",
        help="write machine readable JSON instead of the table",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress the banner, source and summary lines",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _color_enabled(args: argparse.Namespace) -> bool:
    if args.json or args.no_color:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _interactive(args: argparse.Namespace, capture: Capture) -> bool:
    return (
        not capture.offline
        and args.interval > 0
        and not args.json
        and sys.stdout.isatty()
    )


def _source_line(capture: Capture, palette: Palette) -> str:
    if capture.offline:
        return (
            f"Source: {palette.cyan(capture.source)} "
            f"(savefile, {capture.datalink_name})"
        )
    details = f"live capture, {capture.datalink_name}"
    name = getattr(capture, "tstamp_type_name", None)
    precision = getattr(capture, "tstamp_precision_name", None)
    if name and name != "n/a":
        details += f", timestamps {name}/{precision}"
        if getattr(capture, "tstamp_fallback", False):
            details += "; hardware timestamps unavailable"
    return (
        f"Source: {palette.cyan(capture.source)} "
        f"({details})"
    )


def _libpcap_label() -> str:
    try:
        text = libpcap_version()
    except PcapError:
        return "libpcap unavailable"
    match = re.search(r"version\s+(\S+)", text)
    return f"libpcap {match.group(1)}" if match else text


def _render_screen(
    capture: Capture,
    stats: PtpStats,
    args: argparse.Namespace,
    palette: Palette,
    elapsed: float,
    domains: Optional[Set[int]],
    *,
    final: bool = True,
) -> str:
    lines: List[str] = []

    if not args.quiet:
        lines.append(
            palette.bold(f"{PROGRAM} {__version__}")
            + " "
            + palette.dim(f"({_libpcap_label()})")
            + " - layer-2 PTP (gPTP / IEEE 1588-2008) checker"
        )
        lines.append(_source_line(capture, palette))
        if domains:
            values = ", ".join(str(value) for value in sorted(domains))
            lines.append(palette.dim(f"PTP domain filter: {values}"))
        if args.filter:
            lines.append(palette.dim(f"BPF filter: {args.filter}"))
        if not capture.offline:
            lines.append(palette.dim("Press Ctrl-C to stop."))
        lines.append("")

    lines.append(format_table(stats, palette))

    if args.show_offset and _interactive(args, capture):
        recent_offsets = stats.sync_offsets[-10:]
        if recent_offsets:
            lines.append("")
            lines.append(palette.bold("Recent Sync offsets"))
            for measurement in recent_offsets:
                lines.append(format_sync_offset(measurement, palette))

    if args.show_pdelay and _interactive(args, capture):
        # Offline and redirected live runs print each exchange as it is
        # analyzed.  The interactive live view redraws the screen, so it
        # lists recent exchanges instead.
        recent = stats.pdelay_measurements[-10:]
        if recent:
            lines.append("")
            lines.append(palette.bold("Recent Pdelay measurements"))
            for pdelay_measurement in recent:
                lines.append(
                    format_pdelay_measurement(pdelay_measurement, palette)
                )

    show_results = args.debug or (args.results and not args.quiet)
    if show_results and (final or not _interactive(args, capture)):
        lines.append("")
        lines.append(
            format_results(stats, palette, debug=args.debug)
        )
        if args.debug and final:
            lines.append("")
            lines.append(format_diagnostics(stats, palette))
    elif not args.quiet:
        lines.append("")
        lines.append(
            format_summary(
                stats,
                elapsed,
                live=not capture.offline,
                palette=palette,
            )
        )

    return "\n".join(lines) + "\n"


def _run_offline(capture: Capture, stats: PtpStats, args: argparse.Namespace) -> float:
    started = time.monotonic()
    try:
        while True:
            packet = capture.next_packet()
            if packet is None:
                # Offline reads should reach EndOfCapture instead; break
                # rather than spin if a back end reports a timeout.
                break
            stats.add_frame(
                packet.data,
                capture.linktype,
                packet.timestamp,
                packet.timestamp_ns,
            )
            if args.count and stats.ptp_messages >= args.count:
                break
    except EndOfCapture:
        pass
    return time.monotonic() - started


def _run_live(
    capture: Capture,
    stats: PtpStats,
    args: argparse.Namespace,
    palette: Palette,
    domains: Optional[Set[int]],
) -> Tuple[float, bool]:
    started = time.monotonic()
    interactive = _interactive(args, capture)
    last_draw = float("-inf")
    interrupted = False

    try:
        while True:
            packet = capture.next_packet()
            if packet is not None:
                stats.add_frame(
                packet.data,
                capture.linktype,
                packet.timestamp,
                packet.timestamp_ns,
            )
                if args.count and stats.ptp_messages >= args.count:
                    break

            now = time.monotonic()
            if interactive and now - last_draw >= args.interval:
                screen = _render_screen(
                    capture,
                    stats,
                    args,
                    palette,
                    now - started,
                    domains,
                    final=False,
                )
                sys.stdout.write("\x1b[H\x1b[2J" + screen)
                sys.stdout.flush()
                last_draw = now
    except KeyboardInterrupt:
        interrupted = True
    except PcapError as exc:
        if "interrupted system call" in str(exc).lower():
            interrupted = True
        else:
            raise

    return time.monotonic() - started, interrupted


def _print_error(message: str, *, live: bool) -> None:
    print(f"{PROGRAM}: error: {message}", file=sys.stderr)
    lowered = message.lower()
    if live and ("permission" in lowered or "not permitted" in lowered):
        print(
            "Hint: live capture needs root or CAP_NET_RAW.  For example:\n"
            "  sudo setcap cap_net_raw,cap_net_admin=eip \"$(command -v python3)\"\n"
            "or run pyptpchecker with sudo.",
            file=sys.stderr,
        )


def _source_dict(capture: Capture, args: argparse.Namespace) -> dict:
    info: Dict[str, Any] = {}
    if capture.offline:
        kind = "file"
        info["path"] = capture.source
    else:
        kind = "live"
        info.update(
            {
                "interface": capture.source,
                "promiscuous": not args.no_promisc,
                "timestamp_type": getattr(
                    capture, "tstamp_type_name", None
                ),
                "timestamp_precision": getattr(
                    capture, "tstamp_precision_name", None
                ),
                "timestamp_fallback": getattr(
                    capture, "tstamp_fallback", False
                ),
            }
        )
    info.update(
        {
            "kind": kind,
            "linktype": capture.linktype,
            "datalink": capture.datalink_name,
            "filter": args.filter,
        }
    )
    return info


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_interfaces:
        try:
            interfaces = list_interfaces()
        except PcapError as exc:
            _print_error(str(exc), live=False)
            return 1
        if not interfaces:
            print("No capture interfaces found.")
            return 0
        name_width = max(len(interface.name) for interface in interfaces)
        for interface in interfaces:
            line = f"{interface.name:<{name_width}}"
            if interface.description:
                line += f"  {interface.description}"
            print(line.rstrip())
        return 0

    if not args.interface and not args.read:
        parser.error(
            "one of -i/--interface or -r/--read is required "
            "(or use -l/--list-interfaces)"
        )

    domains: Optional[Set[int]] = None
    if args.domain:
        domains = set()
        for values in args.domain:
            domains.update(values)

    palette = Palette(_color_enabled(args))
    config = AnalysisConfig(
        domains=domains,
        sync_interval=args.sync_interval,
        pdelay_interval=args.pdelay_interval,
        follow_up_timeout=args.follow_up_timeout / 1000.0,
        tolerance=args.tolerance / 100.0,
        correction_limit_ns=args.max_correction * 1_000_000_000.0,
        auto_interval=not args.no_auto_interval,
        strict=args.strict,
    )
    stats = PtpStats(config=config)
    capture: Optional[Capture] = None

    try:
        if args.read:
            capture = Capture.open_offline(args.read)
        else:
            capture = Capture.open_live(
                args.interface,
                snaplen=args.snaplen,
                promisc=not args.no_promisc,
                timeout_ms=args.timeout,
                tstamp_type=TSTAMP_TYPES[args.tstamp_type],
            )

        # Print each completed Pdelay exchange as it is analyzed, unless the
        # live view redraws the screen (that view lists recent exchanges
        # itself) or JSON output must stay machine readable.
        if (
            args.show_pdelay
            and not args.json
            and not _interactive(args, capture)
        ):
            def _report_measurement(measurement) -> None:
                print(format_pdelay_measurement(measurement, palette))

            stats.pdelay_analyzer.on_measurement = _report_measurement

        if (
            args.show_offset
            and not args.json
            and not _interactive(args, capture)
        ):
            def _report_offset(measurement) -> None:
                print(format_sync_offset(measurement, palette))

            stats.sync_analyzer.on_offset = _report_offset

        if args.filter:
            capture.set_filter(args.filter)
        elif not capture.offline:
            # Restrict in-kernel traffic to PTP for performance.  If no
            # filter is available for the device's link type, or the
            # expression cannot be compiled, fall back to capturing
            # everything and filtering in user space.
            default_filter = default_ptp_filter(capture.linktype)
            if default_filter:
                try:
                    capture.set_filter(default_filter)
                except PcapError as exc:
                    print(
                        f"{PROGRAM}: warning: {exc}; capturing without a kernel filter",
                        file=sys.stderr,
                    )

        if default_ptp_filter(capture.linktype) is None:
            print(
                f"{PROGRAM}: warning: link type {capture.datalink_name} cannot "
                "carry layer-2 PTP; no PTP packets will be found",
                file=sys.stderr,
            )

        if capture.offline:
            elapsed = _run_offline(capture, stats, args)
            stats.finalize()
        else:
            elapsed, _interrupted = _run_live(
                capture, stats, args, palette, domains
            )
            stats.finalize(time.time())

        if args.json:
            sys.stdout.write(
                dumps(
                    stats_as_dict(
                        stats,
                        source=_source_dict(capture, args),
                        libpcap=libpcap_version(),
                        domains_filter=sorted(domains) if domains else None,
                        elapsed=elapsed,
                        debug=args.debug,
                    )
                )
            )
            sys.stdout.flush()
        else:
            if _interactive(args, capture):
                sys.stdout.write("\x1b[H\x1b[2J")
            sys.stdout.write(
                _render_screen(capture, stats, args, palette, elapsed, domains)
            )
            sys.stdout.flush()

        if args.strict and not stats.passed:
            return 1
        return 0

    except PcapError as exc:
        if args.debug:
            traceback.print_exc()
        _print_error(str(exc), live=bool(args.interface))
        return 1
    except OSError as exc:
        if args.debug:
            traceback.print_exc()
        _print_error(str(exc), live=bool(args.interface))
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        if capture is not None:
            capture.close()


if __name__ == "__main__":
    raise SystemExit(main())

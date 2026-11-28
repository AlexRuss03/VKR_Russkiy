"""Exact measurements from complete IPv6 packet metadata, never from flow totals."""

import math
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address, IPv6Network, ip_address
from itertools import pairwise
from statistics import fmean, pstdev
from typing import Any

from src.common.contracts import FeatureWindow

FEATURE_NAMES = (
    "flow_count",
    "packet_count",
    "byte_count",
    "avg_packet_size",
    "avg_flow_duration",
    "unique_src_ips",
    "src_prefix_entropy",
    "unique_src_prefixes",
    "tcp_ratio",
    "udp_ratio",
    "icmpv6_ratio",
    "syn_flag_ratio",
    "unique_dst_ports",
    "icmpv6_type_128_129_ratio",
    "ndp_message_count",
    "ext_header_ratio",
    "fragment_count",
    "peak_to_avg_ratio",
    "inter_arrival_cv",
)


def parse_time(value: datetime | str | float) -> datetime:
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, (float, int)):
        result = datetime.fromtimestamp(value, UTC)
    elif isinstance(value, str):
        result = datetime.fromisoformat(value)
    else:
        raise TypeError("A timestamp must be a datetime, ISO string, or epoch seconds")
    if result.tzinfo is None:
        result = result.replace(tzinfo=UTC)
    return result.astimezone(UTC)


def aggregate_packets(
    records: Iterable[dict[str, Any]],
    start: datetime | str | float,
    interface: str = "WAN",
) -> FeatureWindow:
    """Measure IPv6 packets in [start, start+5s); packet IDs deduplicate replay.

    Flow duration is the observed span of a bidirectional 5-tuple in this
    window, not the lifetime of a connection. Sources retain packet counts
    as evidence, not an assertion that a source is responsible for an attack.
    Missing packet metadata is represented by null features/incomplete=True.
    An empty iterable means a known empty capture, not a disconnected sensor.
    """
    begin = parse_time(start)
    end = begin + timedelta(seconds=5)
    packets = []
    incomplete = False
    missing: set[str] = set()
    seen_ids = set()
    for original in records:
        try:
            timestamp = parse_time(original["timestamp"])
            if (
                not begin <= timestamp < end
                or original.get("interface", interface) != interface
            ):
                continue
            source, destination = (
                ip_address(original["src_ip"]),
                ip_address(original["dest_ip"]),
            )
            if not isinstance(source, IPv6Address) or not isinstance(
                destination, IPv6Address
            ):
                continue
            packet_id = original.get("id")
            if packet_id is not None:
                if str(packet_id) in seen_ids:
                    continue
                seen_ids.add(str(packet_id))
            protocol = str(original["protocol"]).upper().replace("IPV6-ICMP", "ICMPV6")
            if protocol == "ICMP6":
                protocol = "ICMPV6"
            length = original.get("length")
            if length is None or not math.isfinite(float(length)) or float(length) < 0:
                missing.update(("byte_count", "avg_packet_size"))
                length = None
            if protocol in ("TCP", "UDP") and (
                original.get("src_port") is None or original.get("dest_port") is None
            ):
                missing.update(("flow_count", "avg_flow_duration", "unique_dst_ports"))
            if protocol == "TCP" and (
                not isinstance(original.get("syn"), bool)
                or not isinstance(original.get("ack"), bool)
            ):
                missing.add("syn_flag_ratio")
            if protocol == "ICMPV6" and original.get("icmp_type") is None:
                missing.update(("icmpv6_type_128_129_ratio", "ndp_message_count"))
            if original.get("extension_headers") is None:
                missing.add("ext_header_ratio")
            if not isinstance(original.get("fragment"), bool):
                missing.add("fragment_count")
            packets.append(
                {
                    **original,
                    "timestamp": timestamp,
                    "src_ip": str(source),
                    "dest_ip": str(destination),
                    "protocol": protocol,
                    "length": length,
                }
            )
        except (ValueError, TypeError, KeyError, OverflowError):
            incomplete = True

    count = len(packets)
    byte_count = sum(float(p["length"] or 0) for p in packets)
    sources = Counter(p["src_ip"] for p in packets)
    prefixes = Counter(
        str(IPv6Network(f"{p['src_ip']}/64", strict=False)) for p in packets
    )
    protocols = Counter(p["protocol"] for p in packets)
    flows: dict[tuple, list[float]] = defaultdict(list)
    source_bytes = Counter()
    bins = [0] * 5
    for packet in packets:
        endpoints = sorted(
            (
                (packet["src_ip"], str(packet.get("src_port", ""))),
                (packet["dest_ip"], str(packet.get("dest_port", ""))),
            )
        )
        flows[(tuple(endpoints), packet["protocol"])].append(
            packet["timestamp"].timestamp()
        )
        source_bytes[packet["src_ip"]] += float(packet["length"] or 0)
        bins[min(4, int((packet["timestamp"] - begin).total_seconds()))] += 1
    times = sorted(p["timestamp"].timestamp() for p in packets)
    intervals = [b - a for a, b in pairwise(times)]
    mean_interval = fmean(intervals) if intervals else 0.0
    tcp_count, icmp_count = protocols["TCP"], protocols["ICMPV6"]
    features = {
        "flow_count": float(len(flows)),
        "packet_count": float(count),
        "byte_count": float(byte_count),
        "avg_packet_size": byte_count / count if count else 0.0,
        "avg_flow_duration": fmean(max(t) - min(t) for t in flows.values())
        if flows
        else 0.0,
        "unique_src_ips": float(len(sources)),
        "src_prefix_entropy": -sum(
            (n / count) * math.log2(n / count) for n in prefixes.values()
        )
        if count
        else 0.0,
        "unique_src_prefixes": float(len(prefixes)),
        "tcp_ratio": tcp_count / count if count else 0.0,
        "udp_ratio": protocols["UDP"] / count if count else 0.0,
        "icmpv6_ratio": icmp_count / count if count else 0.0,
        "syn_flag_ratio": sum(
            p.get("syn") is True and p.get("ack") is False
            for p in packets
            if p["protocol"] == "TCP"
        )
        / tcp_count
        if tcp_count
        else 0.0,
        "unique_dst_ports": float(
            len(
                {
                    p["dest_port"]
                    for p in packets
                    if p["protocol"] in ("TCP", "UDP")
                    and p.get("dest_port") is not None
                }
            )
        ),
        "icmpv6_type_128_129_ratio": sum(
            p.get("icmp_type") in (128, 129)
            for p in packets
            if p["protocol"] == "ICMPV6"
        )
        / icmp_count
        if icmp_count
        else 0.0,
        "ndp_message_count": float(
            sum(
                p.get("icmp_type") in (133, 134, 135, 136, 137)
                for p in packets
                if p["protocol"] == "ICMPV6"
            )
        ),
        "ext_header_ratio": sum(bool(p.get("extension_headers")) for p in packets)
        / count
        if count
        else 0.0,
        "fragment_count": float(sum(p.get("fragment") is True for p in packets)),
        "peak_to_avg_ratio": max(bins) / (count / 5) if count else 0.0,
        "inter_arrival_cv": pstdev(intervals) / mean_interval if mean_interval else 0.0,
    }
    for name in missing:
        features[name] = None
    return FeatureWindow(
        id=f"packet-v1:{interface}:{begin.isoformat()}",
        start=begin,
        end=end,
        interface=interface,
        features=features,
        complete=not incomplete and not missing,
        sources=[
            {
                "src_ip": ip,
                "packets": n,
                "bytes": source_bytes[ip],
                "share": n / count,
                "evidence": "observed_packet_count",
            }
            for ip, n in sources.most_common(50)
        ],
    )

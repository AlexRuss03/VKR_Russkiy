"""Read normalized JSONL metadata or replay a capture through TShark.

The adapter extracts only packet headers/metadata. It never starts live capture.
"""

from __future__ import annotations

import asyncio
import csv
import json
from ipaddress import IPv6Address
from pathlib import Path
from shutil import which

from src.collector.normalize import InvalidEvent, timestamp

FIELDS = [
    "frame.time_epoch",
    "frame.number",
    "ipv6.src",
    "ipv6.dst",
    "frame.len",
    "frame.protocols",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "icmpv6.type",
    "ipv6.frag.offset",
    "ipv6.frag.more",
]


def _first(value, default=None):
    if isinstance(value, list):
        return value[0] if value else default
    return value if value not in (None, "") else default


def _boolean(value) -> bool:
    return str(_first(value, "0")).lower() in ("true", "1", "yes")


def parse_packet(record: str | bytes | dict) -> dict:
    """Accept packet-v1 dictionaries and TShark `-T json` packet objects."""
    try:
        data = json.loads(record) if isinstance(record, (str, bytes)) else dict(record)
        layers = data.get("_source", {}).get("layers")
        if layers:
            flat = {}

            def flatten(value):
                if isinstance(value, dict):
                    for key, item in value.items():
                        if isinstance(item, dict):
                            flatten(item)
                        else:
                            flat[key] = _first(item)

            flatten(layers)
            data = packet_from_fields(flat)
        result = dict(data)
        result["timestamp"] = timestamp(data["timestamp"]).isoformat()
        result["src_ip"] = str(IPv6Address(data["src_ip"]))
        result["dest_ip"] = str(IPv6Address(data["dest_ip"]))
        protocol = str(data["protocol"]).upper()
        result["protocol"] = (
            "ICMPv6" if protocol in ("ICMPV6", "58", "IPV6-ICMP") else protocol
        )
        result["length"] = int(data["length"])
        if result["length"] < 0:
            raise ValueError("negative packet length")
        for name in ("src_port", "dest_port", "icmp_type"):
            result[name] = int(data[name]) if data.get(name) not in (None, "") else None
        for name in ("syn", "ack", "fragment"):
            result[name] = (
                _boolean(data.get(name)) if data.get(name) is not None else None
            )
        result["extension_headers"] = data.get("extension_headers")
        # Missing metadata stays missing, never converted into a measured zero.
        return result
    except (ValueError, TypeError, KeyError) as exc:
        raise InvalidEvent(f"Invalid IPv6 packet metadata: {exc}") from exc


def packet_from_fields(fields: dict) -> dict:
    layers = str(_first(fields.get("frame.protocols"), "")).split(":")
    extension_types = {
        "ipv6.hopopts",
        "ipv6.routing",
        "ipv6.dstopts",
        "ipv6.fraghdr",
        "ah",
        "esp",
    }
    extension_headers = [name for name in layers if name in extension_types]
    protocol = (
        "TCP"
        if "tcp" in layers
        else "UDP"
        if "udp" in layers
        else "ICMPv6"
        if "icmpv6" in layers
        else "OTHER"
    )
    return {
        "timestamp": float(_first(fields.get("frame.time_epoch"))),
        "frame_number": _first(fields.get("frame.number")),
        "src_ip": _first(fields.get("ipv6.src")),
        "dest_ip": _first(fields.get("ipv6.dst")),
        "protocol": protocol,
        "length": int(_first(fields.get("frame.len"))),
        "src_port": _first(fields.get("tcp.srcport"))
        or _first(fields.get("udp.srcport")),
        "dest_port": _first(fields.get("tcp.dstport"))
        or _first(fields.get("udp.dstport")),
        "syn": _boolean(fields.get("tcp.flags.syn")),
        "ack": _boolean(fields.get("tcp.flags.ack")),
        "icmp_type": _first(fields.get("icmpv6.type")),
        "extension_headers": extension_headers,
        "fragment": bool(
            _first(fields.get("ipv6.frag.offset")) is not None
            or _first(fields.get("ipv6.frag.more")) is not None
            or "ipv6.fraghdr" in layers
        ),
    }


async def capture_packets(path: Path):
    """Yield IPv6 metadata from an existing .pcap/.pcapng; no shell invocation."""
    executable = which("tshark")
    if not executable:
        raise RuntimeError(
            "TShark is required for PCAP replay; use packet JSONL or install TShark"
        )
    args = [
        executable,
        "-n",
        "-r",
        str(path),
        "-Y",
        "ipv6",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=f",
        "-E",
        "quote=d",
    ]
    for name in FIELDS:
        args.extend(["-e", name])
    process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    stderr_task = asyncio.create_task(process.stderr.read())
    try:
        while line := await process.stdout.readline():
            values = next(csv.reader([line.decode()], delimiter="\t"))
            yield parse_packet(packet_from_fields(dict(zip(FIELDS, values))))
        error = (await stderr_task).decode(errors="replace")
        if await process.wait():
            raise RuntimeError(f"TShark replay failed: {error[-1000:]}")
    finally:
        if process.returncode is None:
            process.terminate()
            await process.wait()
        if not stderr_task.done():
            stderr_task.cancel()

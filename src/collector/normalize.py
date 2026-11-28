"""Validate the EVE envelope without rejecting unknown Suricata extensions."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from ipaddress import ip_address

from src.common.contracts import Mode, NormalizedEvent


class InvalidEvent(ValueError):
    pass


class NonIPv6Event(InvalidEvent):
    pass


def timestamp(value: object) -> datetime:
    try:
        if isinstance(value, (int, float)):
            result = datetime.fromtimestamp(value, UTC)
        elif isinstance(value, datetime):
            result = value
        else:
            result = datetime.fromisoformat(str(value))
        if result.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        return result.astimezone(UTC)
    except (ValueError, TypeError, OverflowError, OSError) as exc:
        raise InvalidEvent("A valid UTC/offset timestamp is required") from exc


def normalize_eve(
    record: str | bytes | dict,
    *,
    sensor: str = "pfsense",
    interface: str = "WAN",
    mode: str = "live",
) -> NormalizedEvent:
    try:
        payload = (
            json.loads(record) if isinstance(record, (str, bytes)) else dict(record)
        )
        if not isinstance(payload, dict) or not isinstance(
            payload.get("event_type"), str
        ):
            raise InvalidEvent("EVE record requires event_type")
        if not payload["event_type"].strip():
            raise InvalidEvent("event_type must not be empty")
        when = timestamp(payload.get("timestamp"))
        payload["timestamp"] = when.isoformat()
        for name in ("src_ip", "dest_ip"):
            if payload.get(name) is not None:
                address = ip_address(payload[name])
                if address.version != 6:
                    raise NonIPv6Event("IPv4 record excluded from IPv6 pipeline")
                payload[name] = str(address)
        iface = str(payload.get("in_iface") or payload.get("interface") or interface)
        identity = json.dumps(
            [sensor, iface, mode, payload],
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        return NormalizedEvent(
            id=hashlib.sha256(identity.encode()).hexdigest(),
            timestamp=when,
            sensor=sensor,
            interface=iface,
            event_type=payload["event_type"],
            src_ip=payload.get("src_ip"),
            dest_ip=payload.get("dest_ip"),
            flow_id=str(payload["flow_id"])
            if payload.get("flow_id") is not None
            else None,
            payload=payload,
            mode=Mode(mode),
        )
    except NonIPv6Event:
        raise
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        raise InvalidEvent(str(exc)) from exc

from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import IPv6Address, IPv6Network
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator, model_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Mode(StrEnum):
    demo = "demo"
    live = "live"


class NormalizedEvent(BaseModel):
    id: str
    timestamp: datetime
    sensor: str = "pfsense"
    interface: str = "WAN"
    event_type: str
    src_ip: str | None = None
    dest_ip: str | None = None
    flow_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    mode: Mode = Mode.live


class FeatureWindow(BaseModel):
    id: str
    start: datetime
    end: datetime
    interface: str = "WAN"
    sensor: str = "pfsense"
    profile: str = "packet-v1"
    features: dict[str, float | None]
    complete: bool = True
    sources: list[dict[str, Any]] = Field(default_factory=list)
    label: str | None = None
    mode: Mode = Mode.live

    @model_validator(mode="after")
    def valid_window(self):
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("Window timestamps must include a timezone")
        if (self.end - self.start).total_seconds() != 5:
            raise ValueError("packet-v1 uses non-overlapping five-second windows")
        return self


class Policy(BaseModel):
    mode: Literal["notify", "confirm", "auto"] = "notify"
    paused: bool = False
    threshold: float = Field(default=0.72, ge=0, le=1)
    consecutive_windows: int = Field(default=3, ge=3, le=12)
    ttl_minutes: int = Field(default=60, ge=1, le=1440)
    cooldown_seconds: int = Field(default=300, ge=15, le=86400)
    max_active: int = Field(default=100, ge=1, le=10000)
    interface: str = "WAN"
    protected_prefixes: list[str] = Field(
        default_factory=lambda: ["fe80::/10", "ff00::/8", "::1/128"]
    )

    @field_validator("protected_prefixes")
    @classmethod
    def prefixes(cls, value: list[str]) -> list[str]:
        return [str(IPv6Network(v.strip(), strict=False)) for v in value if v.strip()]


class ActionRequest(BaseModel):
    target: str
    interface: str = "WAN"
    reason: str = Field(min_length=3, max_length=500)
    ttl_minutes: int = Field(default=60, ge=1, le=1440)
    anomaly_id: str | None = None
    idempotency_key: str = Field(min_length=8, max_length=100)

    @field_validator("target")
    @classmethod
    def address(cls, value: str) -> str:
        return str(IPv6Address(value))


class AllowlistRequest(BaseModel):
    network: str
    reason: str = Field(min_length=3, max_length=500)
    hours: int | None = Field(default=None, ge=1, le=8760)

    @field_validator("network")
    @classmethod
    def network_valid(cls, value: str) -> str:
        return str(IPv6Network(value, strict=False))


class Feedback(BaseModel):
    disposition: Literal["false_positive", "ignored", "confirmed"]

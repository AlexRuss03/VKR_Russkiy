"""At-least-once Redis Streams transport. No Pub/Sub feedback path."""

from __future__ import annotations

import socket
import uuid
from collections.abc import Awaitable, Callable

from redis.exceptions import ResponseError

from src.common.contracts import NormalizedEvent


class RedisStreamAdapter:
    def __init__(
        self,
        url: str,
        *,
        stream: str = "suricata:events",
        group: str = "ipv6-guard",
        client=None,
    ):
        if client is None:
            from redis.asyncio import Redis

            client = Redis.from_url(
                url, decode_responses=True, socket_timeout=5, socket_connect_timeout=5
            )
        self.client = client
        self.stream, self.group = stream, group
        self.consumer = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self.ready = False

    async def prepare(self) -> None:
        if not self.ready:
            try:
                await self.client.xgroup_create(
                    self.stream, self.group, id="0", mkstream=True
                )
            except ResponseError as exc:
                if "BUSYGROUP" not in str(exc):
                    raise
            self.ready = True

    async def publish(self, event: NormalizedEvent) -> str:
        await self.prepare()
        # Never trim unacknowledged messages using MAXLEN.
        return await self.client.xadd(self.stream, {"event": event.model_dump_json()})

    async def consume_once(
        self,
        on_event: Callable[[NormalizedEvent], Awaitable[None]],
        seen: Callable[[str], bool],
        mark: Callable[[str], None],
    ) -> int:
        await self.prepare()
        # Recover abandoned deliveries before accepting new work.
        reclaimed = await self.client.xautoclaim(
            self.stream,
            self.group,
            self.consumer,
            min_idle_time=30000,
            start_id="0-0",
            count=128,
        )
        messages = list(reclaimed[1])
        if not messages:
            # Retry this consumer's failures immediately; restart recovery uses XAUTOCLAIM.
            own = await self.client.xreadgroup(
                self.group, self.consumer, {self.stream: "0"}, count=128
            )
            messages = [entry for _, entries in own for entry in entries]
        if not messages:
            fresh = await self.client.xreadgroup(
                self.group, self.consumer, {self.stream: ">"}, count=128, block=10
            )
            messages = [entry for _, entries in fresh for entry in entries]
        count = 0
        for message_id, fields in messages:
            raw = fields.get("event", fields.get(b"event"))
            try:
                event = NormalizedEvent.model_validate_json(raw)
            except (ValueError, TypeError) as exc:
                # Bad external producers must not poison the entire consumer group.
                await self.client.xadd(
                    self.stream + ":dead",
                    {
                        "message_id": message_id,
                        "error": str(exc)[:300],
                        "event": raw or "",
                        "group": self.group,
                    },
                )
                await self.client.xack(self.stream, self.group, message_id)
                continue
            if not seen(event.id):
                await on_event(event)
                mark(event.id)
                count += 1
            await self.client.xack(self.stream, self.group, message_id)
        if messages:
            await self.trim_acknowledged()
        return count

    async def trim_acknowledged(self) -> None:
        """Retain every group's pending/unread records; durable storage owns history.

        Groups must be provisioned before producers start. A newly created group
        can consume retained records, not events already committed and trimmed.
        """
        bounds = []
        for group in await self.client.xinfo_groups(self.stream):
            name = group.get("name", group.get(b"name"))
            pending = await self.client.xpending(self.stream, name)
            count = pending.get("pending", pending.get(b"pending", 0))
            bound = (
                pending.get("min", pending.get(b"min"))
                if count
                else group.get("last-delivered-id", group.get(b"last-delivered-id"))
            )
            if not bound:
                return
            bounds.append(bound.decode() if isinstance(bound, bytes) else bound)
        if bounds:
            minimum = min(bounds, key=lambda value: tuple(map(int, value.split("-"))))
            if minimum != "0-0":
                await self.client.xtrim(self.stream, minid=minimum, approximate=False)

    async def close(self) -> None:
        await self.client.aclose()

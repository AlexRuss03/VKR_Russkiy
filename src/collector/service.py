"""Restart-safe local/SFTP EVE acquisition with a bounded durable outbox."""

from __future__ import annotations

import asyncio
import hashlib
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from prometheus_client import Counter

from src.collector.normalize import InvalidEvent, NonIPv6Event, normalize_eve
from src.collector.spool import DurableSpool
from src.collector.streams import RedisStreamAdapter
from src.common.contracts import NormalizedEvent
from src.telemetry.tshark import capture_packets, parse_packet

EVENTS_PROCESSED = Counter(
    "events_processed_total", "Collector events delivered to the application"
)
PARSE_ERRORS = Counter("parse_errors_total", "Malformed collector source records")
READ_BYTES = 2 * 1024**2
MAX_LINE_BYTES = 1024**2


class CollectorService:
    def __init__(self, settings, on_event, root: Path | None = None):
        self.settings, self.on_event = settings, on_event
        self.root = Path(root) if root is not None else Path("data/collector")
        self.spool = DurableSpool(
            self.root, int(getattr(settings, "collector_spool_bytes", 1024**3))
        )
        self.mode = str(getattr(settings, "mode", "live"))
        self.interface = str(getattr(settings, "collector_interface", "WAN"))
        self.sensor = str(getattr(settings, "collector_sensor", "pfsense"))
        self.redis = None
        if getattr(settings, "redis_url", ""):
            stream = (
                "suricata:events" if self.mode == "live" else "suricata:events:demo"
            )
            self.redis = RedisStreamAdapter(settings.redis_url, stream=stream)
        self._stop = asyncio.Event()
        self._task = None
        self._running = False
        self._closed = False
        self._ssh = None
        self._sftp = None
        self._last_event = None
        self._last_received = None
        self._last_poll = None
        self._error = None
        self._errors = []
        self._counters = {
            "events_processed_total": 0,
            "parse_errors_total": 0,
            "ignored_ipv4_total": 0,
            "rotations_total": 0,
            "duplicates_total": 0,
        }

    def status(self) -> dict:
        configured = bool(
            getattr(self.settings, "eve_path", "")
            or getattr(self.settings, "packet_path", "")
            or self.redis
        )
        state = (
            "unconfigured"
            if not configured
            else "error"
            if self._error
            else "running"
            if self._running
            else "stopped"
        )
        return {
            "state": state,
            "configured": configured,
            "running": self._running,
            "transport": "sftp" if getattr(self.settings, "ssh_host", "") else "local",
            "redis": bool(self.redis),
            "last_event": self._last_event,
            "last_received_at": self._last_received,
            "last_poll": self._last_poll,
            "error": self._error,
            "errors": list(self._errors),
            "spool_bytes": self.spool.bytes if not self._closed else 0,
            "spool_count": self.spool.count if not self._closed else 0,
            "spool_limit_bytes": self.spool.max_bytes,
            **self._counters,
        }

    async def start(self) -> None:
        if self._closed:
            raise RuntimeError("Collector is closed; create a new instance to restart")
        if self._task is None or self._task.done():
            self._stop.clear()
            self._task = asyncio.create_task(self.run(), name="ipv6-collector")

    async def run(self) -> None:
        self._running = True
        try:
            while not self._stop.is_set():
                await self.poll_once()
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=1)
                except TimeoutError:
                    pass
        finally:
            self._running = False

    async def stop(self) -> None:
        self._stop.set()
        if self._task and self._task is not asyncio.current_task():
            try:
                await asyncio.wait_for(self._task, timeout=10)
            except (TimeoutError, asyncio.CancelledError):
                self._task.cancel()
        await self._close_ssh()
        if self.redis:
            await self.redis.close()
        if not self._closed:
            self.spool.close()
            self._closed = True

    def _report_error(self, exc: Exception) -> None:
        self._error = f"{type(exc).__name__}: {exc}"
        self._errors = (
            self._errors
            + [{"at": datetime.now(UTC).isoformat(), "message": self._error}]
        )[-10:]

    async def poll_once(self) -> None:
        """One bounded acquisition/delivery cycle, also useful for deterministic tests."""
        self._error = None
        self._last_poll = datetime.now(UTC).isoformat()
        # Failure to publish must not prevent acquisition into the durable spool.
        try:
            await self._flush()
        except Exception as exc:  # noqa: BLE001 - isolate callback/transport failures and expose health
            self._report_error(exc)
        eve_path = getattr(self.settings, "eve_path", "")
        if eve_path:
            try:
                if getattr(self.settings, "ssh_host", ""):
                    await self._poll_sftp(eve_path)
                else:
                    await self._poll_local(Path(eve_path), packet=False)
            except Exception as exc:  # noqa: BLE001 - source failure must not terminate other adapters
                self._report_error(exc)
                await self._close_ssh()
        packet_path = getattr(self.settings, "packet_path", "")
        if packet_path:
            try:
                path = Path(packet_path)
                if path.suffix.lower() in (".pcap", ".pcapng", ".cap"):
                    await self._poll_capture(path)
                else:
                    await self._poll_local(path, packet=True)
            except Exception as exc:  # noqa: BLE001 - preserve worker and spool after adapter failures
                self._report_error(exc)
        try:
            await self._flush()
        except Exception as exc:  # noqa: BLE001 - callback can fail with application-specific exceptions
            self._report_error(exc)

    async def _deliver(self, event: NormalizedEvent) -> None:
        if event.mode.value != self.mode:
            raise ValueError("Collector event mode does not match this deployment")
        await self.on_event(event)
        self._last_event = event.timestamp.isoformat()
        self._last_received = datetime.now(UTC).isoformat()
        self._counters["events_processed_total"] += 1
        EVENTS_PROCESSED.inc()

    async def _flush(self) -> None:
        for event in self.spool.items():
            if self.redis:
                await self.redis.publish(event)
                self.spool.published(event.id)
            elif not self.spool.contains(event.id):
                await self._deliver(event)
                self.spool.delivered(event.id)
            else:
                self.spool.published(event.id)
        if self.redis:
            await self.redis.consume_once(
                self._deliver, self.spool.contains, self.spool.delivered
            )

    def _ingest(
        self, data: bytes, source: str, checkpoint: dict, *, packet: bool
    ) -> None:
        offset = int(checkpoint.get("offset", 0))
        consumed = 0
        for line in data.splitlines(keepends=True):
            if not line.endswith(b"\n"):
                if len(line) > MAX_LINE_BYTES:
                    raise InvalidEvent(
                        "Source line exceeds 1 MiB; checkpoint retained for inspection"
                    )
                break  # A partial line is reread from the uncommitted offset next poll.
            consumed += len(line)
            next_checkpoint = {
                **checkpoint,
                "offset": offset + consumed,
                "anchor": data[max(0, consumed - 128) : consumed].hex(),
            }
            event = None
            if line.strip():
                try:
                    if len(line) > MAX_LINE_BYTES:
                        raise InvalidEvent("Source line exceeds 1 MiB")
                    record = parse_packet(line) if packet else line
                    if packet:
                        record = {**record, "event_type": "packet"}
                    event = normalize_eve(
                        record,
                        sensor=self.sensor,
                        interface=self.interface,
                        mode=self.mode,
                    )
                except NonIPv6Event:
                    self._counters["ignored_ipv4_total"] += 1
                except InvalidEvent:
                    self._counters["parse_errors_total"] += 1
                    PARSE_ERRORS.inc()
            inserted = self.spool.enqueue(event, source, next_checkpoint)
            if event and not inserted:
                self._counters["duplicates_total"] += 1

    async def _poll_local(self, path: Path, *, packet: bool) -> None:
        # Oldest rotated files first; compressed archives are explicitly excluded.
        paths = [
            item
            for item in path.parent.glob(path.name + "*")
            if item.is_file() and item.suffix not in (".gz", ".zip", ".bz2", ".xz")
        ]
        if not paths:
            raise FileNotFoundError(f"Configured telemetry file does not exist: {path}")
        paths.sort(key=lambda item: (item == path, item.stat().st_mtime_ns))
        for item in paths:
            stat = item.stat()
            source = f"{'packet' if packet else 'eve'}:local:{path.resolve()}:{stat.st_dev}:{stat.st_ino}"
            checkpoint = self.spool.checkpoint(source)
            offset = int(checkpoint.get("offset", 0))
            anchor = bytes.fromhex(checkpoint.get("anchor", ""))
            with item.open("rb") as handle:
                if offset:
                    handle.seek(max(0, offset - len(anchor)))
                    actual = handle.read(len(anchor))
                    if stat.st_size < offset or actual != anchor:
                        offset = 0
                        checkpoint = {}
                        self._counters["rotations_total"] += 1
                handle.seek(offset)
                chunk = handle.read(READ_BYTES)
            if chunk:
                self._ingest(
                    chunk, source, {**checkpoint, "offset": offset}, packet=packet
                )

    async def _connect_sftp(self) -> None:
        if self._sftp is not None:
            return
        known = getattr(self.settings, "ssh_known_hosts", "")
        key = getattr(self.settings, "ssh_key", "")
        user = getattr(self.settings, "ssh_user", "")
        if not known or not Path(known).is_file():
            raise ValueError("SFTP requires a pinned ssh_known_hosts file")
        if not key or not Path(key).is_file() or not user:
            raise ValueError("SFTP requires ssh_user and an existing ssh_key file")
        if user.lower() in ("root", "admin"):
            raise ValueError(
                "SFTP requires a dedicated non-administrator read-only account"
            )
        import asyncssh

        self._ssh = await asyncssh.connect(
            self.settings.ssh_host,
            port=int(getattr(self.settings, "ssh_port", 22)),
            username=user,
            client_keys=[key],
            known_hosts=known,
            agent_path=None,
            password=None,
            login_timeout=10,
        )
        self._sftp = await self._ssh.start_sftp_client()

    async def _poll_sftp(self, configured: str) -> None:
        await self._connect_sftp()
        path = PurePosixPath(configured)
        if not path.is_absolute():
            raise ValueError("Remote eve_path must be an absolute path")
        files = await self._sftp.glob(str(path) + "*")
        files = [
            name
            for name in files
            if PurePosixPath(name).suffix not in (".gz", ".zip", ".bz2", ".xz")
        ]
        if not files:
            raise FileNotFoundError(f"No remote EVE files matched {configured}")
        for name in sorted(files, key=lambda name: (name == configured, name)):
            async with self._sftp.open(name, "rb") as handle:
                head = await handle.read(MAX_LINE_BYTES + 1)
                first, separator, _ = head.partition(b"\n")
                if not separator:
                    if len(head) > MAX_LINE_BYTES:
                        raise InvalidEvent("Remote source line exceeds 1 MiB")
                    continue
                # SFTP v3 has no portable inode; stable first-line fingerprint follows renames.
                fingerprint = hashlib.sha256(first).hexdigest()
                source = (
                    f"eve:sftp:{self.settings.ssh_host}:{path.parent}:{fingerprint}"
                )
                checkpoint = self.spool.checkpoint(source)
                offset = int(checkpoint.get("offset", 0))
                anchor = bytes.fromhex(checkpoint.get("anchor", ""))
                if offset:
                    await handle.seek(max(0, offset - len(anchor)))
                    actual = await handle.read(len(anchor))
                    if actual != anchor:
                        offset, checkpoint = 0, {}
                        self._counters["rotations_total"] += 1
                await handle.seek(offset)
                chunk = await handle.read(READ_BYTES)
                if chunk:
                    self._ingest(
                        chunk, source, {**checkpoint, "offset": offset}, packet=False
                    )

    async def _poll_capture(self, path: Path) -> None:
        stat = path.stat()
        source = f"capture:{path.resolve()}:{stat.st_size}:{stat.st_mtime_ns}"
        checkpoint = self.spool.checkpoint(source)
        if checkpoint.get("complete"):
            return
        skip = int(checkpoint.get("packets", 0))
        index = 0
        async for packet in capture_packets(path):
            index += 1
            if index <= skip:
                continue
            event = normalize_eve(
                {**packet, "event_type": "packet", "capture_index": index},
                sensor=self.sensor,
                interface=self.interface,
                mode=self.mode,
            )
            self.spool.enqueue(event, source, {"packets": index})
            if self.spool.count >= 128:
                await self._flush()
        self.spool.enqueue(None, source, {"packets": index, "complete": True})

    async def _close_ssh(self) -> None:
        if self._sftp:
            self._sftp.exit()
            self._sftp = None
        if self._ssh:
            self._ssh.close()
            await self._ssh.wait_closed()
            self._ssh = None

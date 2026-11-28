"""SQLite outbox: records and file offsets commit in one durable transaction."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from src.common.contracts import NormalizedEvent


class SpoolFull(RuntimeError):
    pass


class DurableSpool:
    def __init__(self, root: Path, max_bytes: int = 1024**3):
        root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.db = sqlite3.connect(root / "collector.sqlite3")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute(f"PRAGMA max_page_count={max(32, max_bytes // 4096)}")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS pending (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL,
                payload TEXT NOT NULL, size INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS checkpoints (source TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS delivered (id TEXT PRIMARY KEY, at REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS delivered_at ON delivered(at);
        """)
        self.db.commit()

    def checkpoint(self, source: str) -> dict:
        row = self.db.execute(
            "SELECT value FROM checkpoints WHERE source=?", (source,)
        ).fetchone()
        return json.loads(row[0]) if row else {}

    def contains(self, event_id: str) -> bool:
        return (
            self.db.execute(
                "SELECT 1 FROM delivered WHERE id=?", (event_id,)
            ).fetchone()
            is not None
        )

    def enqueue(
        self,
        event: NormalizedEvent | None,
        source: str | None = None,
        checkpoint: dict | None = None,
    ) -> bool:
        encoded = event.model_dump_json() if event else ""
        size = len(encoded.encode())
        inserted = False
        try:
            with self.db:
                if event and not self.contains(event.id):
                    existing = self.db.execute(
                        "SELECT 1 FROM pending WHERE id=?", (event.id,)
                    ).fetchone()
                    if not existing:
                        if self.bytes + size > self.max_bytes:
                            raise SpoolFull(
                                "Collector disk spool is full; source checkpoint retained"
                            )
                        self.db.execute(
                            "INSERT INTO pending(id,payload,size) VALUES(?,?,?)",
                            (event.id, encoded, size),
                        )
                        inserted = True
                if source is not None and checkpoint is not None:
                    self.db.execute(
                        "INSERT OR REPLACE INTO checkpoints VALUES(?,?)",
                        (source, json.dumps(checkpoint)),
                    )
        except sqlite3.OperationalError as exc:
            if "full" in str(exc).lower():
                raise SpoolFull("Collector spool database capacity reached") from exc
            raise
        return inserted

    def items(self, limit: int = 128) -> list[NormalizedEvent]:
        return [
            NormalizedEvent.model_validate_json(row[0])
            for row in self.db.execute(
                "SELECT payload FROM pending ORDER BY seq LIMIT ?", (limit,)
            ).fetchall()
        ]

    def published(self, event_id: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM pending WHERE id=?", (event_id,))

    def delivered(self, event_id: str) -> None:
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO delivered VALUES(?,?)", (event_id, time.time())
            )
            self.db.execute("DELETE FROM pending WHERE id=?", (event_id,))
            # Bounded seven-day dedup history; downstream storage also uses event IDs.
            self.db.execute(
                "DELETE FROM delivered WHERE at < ?", (time.time() - 7 * 86400,)
            )

    @property
    def bytes(self) -> int:
        return self.db.execute("SELECT COALESCE(SUM(size),0) FROM pending").fetchone()[
            0
        ]

    @property
    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM pending").fetchone()[0]

    def close(self) -> None:
        self.db.close()

import uuid
from datetime import timedelta
from sqlalchemy import DateTime, JSON, String, select, delete
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from src.common.contracts import utcnow


class Base(DeclarativeBase):
    pass


class StoredRecord(Base):
    __tablename__ = "records"
    collection: Mapped[str] = mapped_column(String(40), primary_key=True)
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    timestamp: Mapped[object] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    payload: Mapped[dict] = mapped_column(JSON)


class Configuration(Base):
    __tablename__ = "configuration"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)


class Repository:
    def __init__(self, url: str):
        self.engine = create_async_engine(url)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def initialize(self):
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def close(self):
        await self.engine.dispose()

    async def put(self, collection: str, data: dict):
        async with self.sessions() as session:
            row = await session.get(StoredRecord, (collection, str(data["id"])))
            if row:
                row.payload = dict(data)
            else:
                session.add(
                    StoredRecord(
                        collection=collection, id=str(data["id"]), payload=data
                    )
                )
            await session.commit()
        return data

    async def get(self, collection: str, identifier: str):
        async with self.sessions() as session:
            row = await session.get(StoredRecord, (collection, identifier))
            return dict(row.payload) if row else None

    async def list(self, collection: str, limit: int | None = 1000):
        async with self.sessions() as session:
            result = await session.scalars(
                select(StoredRecord)
                .where(StoredRecord.collection == collection)
                .order_by(StoredRecord.timestamp.desc())
                .limit(limit)
            )
            return [dict(row.payload) for row in result]

    async def remove(self, collection: str, identifier: str):
        async with self.sessions() as session:
            await session.execute(
                delete(StoredRecord).where(
                    StoredRecord.collection == collection, StoredRecord.id == identifier
                )
            )
            await session.commit()

    async def config(self, key: str, default=None):
        async with self.sessions() as session:
            row = await session.get(Configuration, key)
            return dict(row.payload) if row else default

    async def set_config(self, key: str, data: dict):
        async with self.sessions() as session:
            row = await session.get(Configuration, key)
            if row:
                row.payload = dict(data)
            else:
                session.add(Configuration(key=key, payload=data))
            await session.commit()
        return data

    async def audit(self, actor: str, event: str, detail: str, mode: str):
        return await self.put(
            "audit",
            {
                "id": str(uuid.uuid4()),
                "timestamp": utcnow().isoformat(),
                "actor": actor,
                "event": event,
                "detail": detail,
                "mode": mode,
            },
        )

    async def retain(self):
        async with self.sessions() as session:
            for collections, days in [
                (("events", "flows"), 7),
                (("traffic", "windows", "notifications"), 90),
                (("sessions",), 1),
            ]:
                await session.execute(
                    delete(StoredRecord).where(
                        StoredRecord.collection.in_(collections),
                        StoredRecord.timestamp < utcnow() - timedelta(days=days),
                    )
                )
            await session.commit()

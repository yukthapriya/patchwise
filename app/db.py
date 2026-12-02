"""Database layer: SQLAlchemy models on PostgreSQL + pgvector."""
from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from pgvector.sqlalchemy import Vector
from sqlalchemy import (JSON, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint,
                        create_engine, text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from .config import get_settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    repo: Mapped[str] = mapped_column(String(300), index=True)          # owner/name or local label
    repo_url: Mapped[str] = mapped_column(String(500))
    ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    installation_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ecosystem: Mapped[str | None] = mapped_column(String(40), nullable=True)
    package: Mapped[str | None] = mapped_column(String(200), nullable=True)
    current_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    advisory_ids: Mapped[list] = mapped_column(JSON, default=list)
    title: Mapped[str] = mapped_column(String(500), default="")
    source: Mapped[str] = mapped_column(String(40), default="manual")  # manual | scan | webhook
    status: Mapped[str] = mapped_column(String(40), default="queued", index=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    report: Mapped[dict] = mapped_column(JSON, default=dict)
    patch: Mapped[str | None] = mapped_column(Text, nullable=True)
    pr_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    events: Mapped[list["Event"]] = relationship(back_populates="investigation", cascade="all, delete-orphan",
                                                 order_by="Event.id")

    def to_dict(self, with_events: bool = False) -> dict[str, Any]:
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        for k in ("created_at", "updated_at"):
            d[k] = d[k].isoformat() if d[k] else None
        if with_events:
            d["events"] = [e.to_dict() for e in self.events]
        return d


class Event(Base):
    """Append-only audit log of every agent step (shown as the investigation timeline)."""
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    agent: Mapped[str] = mapped_column(String(40))
    level: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    investigation: Mapped[Investigation] = relationship(back_populates="events")

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "agent": self.agent, "level": self.level, "message": self.message,
                "data": self.data, "created_at": self.created_at.isoformat()}


class Memory(Base):
    """Long-term agent memory: advisories, prior fixes, human decisions — searchable by vector."""
    __tablename__ = "memories"
    __table_args__ = (UniqueConstraint("kind", "key", name="uq_memory_kind_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    key: Mapped[str] = mapped_column(String(300))
    content: Mapped[str] = mapped_column(Text)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    embedding = mapped_column(Vector(get_settings().embedding_dim))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


_engine = None
_Session = None


def engine():
    global _engine, _Session
    if _engine is None:
        _engine = create_engine(get_settings().database_url, pool_pre_ping=True, pool_size=10, max_overflow=10)
        _Session = sessionmaker(_engine, expire_on_commit=False)
    return _engine


@contextmanager
def session() -> Iterator[Any]:
    engine()
    s = _Session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def init_db() -> None:
    eng = engine()
    with eng.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    Base.metadata.create_all(eng)
    with eng.begin() as conn:
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_memories_embedding ON memories "
            "USING hnsw (embedding vector_cosine_ops)"))


def psycopg_url() -> str:
    """Plain libpq URL for the LangGraph Postgres checkpointer."""
    return get_settings().database_url.replace("postgresql+psycopg://", "postgresql://")

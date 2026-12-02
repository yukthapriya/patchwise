"""Persistent agent memory on pgvector: advisories seen, fixes applied, human decisions."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from .db import Memory, session
from .llm import embed


def remember(kind: str, key: str, content: str, meta: dict[str, Any] | None = None) -> None:
    vec = embed(content)
    stmt = insert(Memory).values(kind=kind, key=key, content=content, meta=meta or {}, embedding=vec)
    stmt = stmt.on_conflict_do_update(constraint="uq_memory_kind_key",
                                      set_={"content": content, "meta": meta or {}, "embedding": vec})
    with session() as s:
        s.execute(stmt)


def recall(query: str, kind: str | None = None, k: int = 5, max_distance: float = 0.8) -> list[dict[str, Any]]:
    vec = embed(query)
    dist = Memory.embedding.cosine_distance(vec).label("distance")
    q = select(Memory, dist).order_by(dist).limit(k)
    if kind:
        q = q.where(Memory.kind == kind)
    with session() as s:
        rows = s.execute(q).all()
    return [{"kind": m.kind, "key": m.key, "content": m.content, "meta": m.meta, "distance": round(float(d), 4)}
            for m, d in rows if d is not None and d <= max_distance]

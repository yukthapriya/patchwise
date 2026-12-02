"""LLM access via the OpenAI Responses API (through LangChain).

Every agent calls `structured()` and must handle a `None` result: when no API key is
configured, or the model call fails, agents fall back to deterministic logic so the
pipeline never silently stalls.
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
from typing import TypeVar

from pydantic import BaseModel

from .config import get_settings

log = logging.getLogger(__name__)
T = TypeVar("T", bound=BaseModel)

_chat = None
_emb = None


def llm_available() -> bool:
    return bool(get_settings().openai_api_key)


def _chat_model():
    global _chat
    if _chat is None:
        from langchain_openai import ChatOpenAI
        s = get_settings()
        _chat = ChatOpenAI(model=s.openai_model, api_key=s.openai_api_key, use_responses_api=True,
                           timeout=120, max_retries=2)
    return _chat


def structured(system: str, user: str, schema: type[T]) -> T | None:
    """Ask the model for an answer conforming to `schema`. Returns None if unavailable/failed."""
    if not llm_available():
        return None
    try:
        model = _chat_model().with_structured_output(schema)
        return model.invoke([("system", system), ("user", user)])
    except Exception as exc:  # network, quota, schema errors
        log.warning("LLM call failed (%s): %s", schema.__name__, exc)
        return None


# ---------------------------------------------------------------- embeddings

def _hash_embed(text: str, dim: int) -> list[float]:
    """Deterministic feature-hashing embedding (used when no OpenAI key is configured)."""
    vec = [0.0] * dim
    tokens = re.findall(r"[a-z0-9_.\-]+", text.lower())
    grams = tokens + [f"{a} {b}" for a, b in zip(tokens, tokens[1:])]
    for g in grams:
        h = hashlib.blake2b(g.encode(), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "little") % dim
        sign = 1.0 if h[4] & 1 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def embed(text: str) -> list[float]:
    s = get_settings()
    if llm_available():
        global _emb
        try:
            if _emb is None:
                from langchain_openai import OpenAIEmbeddings
                _emb = OpenAIEmbeddings(model=s.openai_embedding_model, dimensions=s.embedding_dim,
                                        api_key=s.openai_api_key)
            return _emb.embed_query(text[:8000])
        except Exception as exc:
            log.warning("embedding failed, using hash embedding: %s", exc)
    return _hash_embed(text, s.embedding_dim)

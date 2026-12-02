"""Shared state definition and helpers for all agents."""
from __future__ import annotations

import logging
from typing import Any, TypedDict

from ..db import Event, Investigation, session

log = logging.getLogger("patchwise.agents")


class InvestigationState(TypedDict, total=False):
    investigation_id: str
    repo: str                 # owner/name (GitHub) or label
    repo_url: str
    ref: str | None
    installation_id: int | None
    ecosystem: str
    package: str
    current_version: str | None
    advisory_ids: list[str]
    workdir: str
    dependency: dict[str, Any]
    plan: list[str]
    research: dict[str, Any]
    code: dict[str, Any]
    risk: dict[str, Any]
    remediation: dict[str, Any]
    validation: dict[str, Any]
    approval: dict[str, Any]
    attempts: int
    pr_url: str | None
    status: str


def emit(inv_id: str, agent: str, message: str, data: dict[str, Any] | None = None, level: str = "info") -> None:
    log.info("[%s] %s: %s", inv_id[:8], agent, message)
    with session() as s:
        s.add(Event(investigation_id=inv_id, agent=agent, level=level, message=message, data=data or {}))


def update(inv_id: str, **fields: Any) -> None:
    with session() as s:
        inv = s.get(Investigation, inv_id)
        if inv is None:
            return
        report_patch = fields.pop("report_patch", None)
        for k, v in fields.items():
            setattr(inv, k, v)
        if report_patch:
            inv.report = {**(inv.report or {}), **report_patch}

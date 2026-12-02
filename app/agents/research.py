"""Research Agent: gathers CVE/GHSA advisories, affected ranges, fixed versions and prior knowledge."""
from __future__ import annotations

import re

from pydantic import BaseModel, Field

from .. import memory
from ..llm import structured
from ..tools import advisories as adv_tools
from ..tools.registry import safe_candidates
from ..tools.versions import choose_fix_version, is_affected
from .common import InvestigationState, emit, update

AGENT = "research"


class ResearchInsight(BaseModel):
    impact_summary: str = Field(description="2-3 sentence plain-English explanation of the vulnerability and its impact")
    vulnerable_functions: list[str] = Field(description="Public API symbols (function/class/argument names) of the "
                                                        "package whose use exposes the vulnerability")
    exploit_preconditions: list[str] = Field(description="Conditions an application must meet to be exploitable")
    upgrade_notes: str = Field(description="Known breaking changes or migration notes for the fixed version")


def _first_sentences(s: dict, n: int = 2) -> str:
    text = re.sub(r"\s+", " ", (s.get("details") or s.get("summary") or "").replace("`", "")).strip()
    parts = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(parts[:n]) or s.get("summary", "")


def research(state: InvestigationState) -> InvestigationState:
    inv, eco, pkg, cur = state["investigation_id"], state["ecosystem"], state["package"], state.get("current_version")
    ids = state.get("advisory_ids") or []
    records = [r for r in (adv_tools.get_vuln(i) for i in ids) if r] if ids else adv_tools.query_package(eco, pkg, cur)
    if ids and cur:  # caller-provided advisories: keep only those that actually affect this version
        records = [r for r in records if is_affected(cur, r.get("affected", []), pkg, eco)] or records
    summaries = [adv_tools.summarize(r) for r in records]
    emit(inv, AGENT, f"Found {len(summaries)} advisories for {pkg}@{cur or 'unpinned'}",
         {"advisories": [{k: s[k] for k in ("id", "cve", "severity", "cvss_score", "summary")} for s in summaries]})

    fix = choose_fix_version(cur, records, pkg, eco) if records else None
    affected = bool(cur) and any(is_affected(cur, r.get("affected", []), pkg, eco) for r in records)
    if not cur and records:
        affected = True  # unpinned: can resolve to a vulnerable version; pin to a safe floor
    candidates = safe_candidates(eco, pkg, cur, fix, records, is_affected) if fix else []
    emit(inv, AGENT, f"Current version affected: {affected}. Minimal safe version: {fix or 'none published'}",
         {"upgrade_candidates": candidates})

    prior = []
    for s in summaries:
        memory.remember("advisory", s["id"], f"{s['id']} {s['cve'] or ''} {pkg} {s['summary']} {s['details'][:1500]}",
                        {"package": pkg, "ecosystem": eco, "severity": s["severity"], "cvss": s["cvss_score"]})
        prior += memory.recall(f"fix {pkg} {s['summary']}", kind="fix", k=3)
    if prior:
        emit(inv, AGENT, f"Recalled {len(prior)} related past remediations from memory",
             {"memories": [{"key": p["key"], "distance": p["distance"]} for p in prior]})

    insight = None
    if summaries:
        insight = structured(
            "You are a senior application-security researcher. Be precise and conservative; never invent APIs.",
            f"Package: {pkg} ({eco}) version {cur}\nProposed fixed version: {fix}\n\nAdvisories:\n" +
            "\n\n".join(f"{s['id']} ({s['cve']}), CVSS {s['cvss_score']} {s['cvss_vector']}\n{s['details'][:3000]}"
                        for s in summaries),
            ResearchInsight)
    symbols = sorted({sym for s in summaries for sym in s["symbols"]} |
                     set(insight.vulnerable_functions if insight else []))
    result = {
        "advisories": [{k: v for k, v in s.items() if k != "affected"} for s in summaries],
        "affected": affected,
        "fix_version": fix,
        "candidates": candidates,
        "symbols": symbols,
        "insight": insight.model_dump() if insight else {
            "impact_summary": _first_sentences(max(summaries, key=lambda s: s["cvss_score"] or 0)) if summaries else "",
            "vulnerable_functions": symbols,
            "exploit_preconditions": [],
            "upgrade_notes": "",
        },
        "llm": insight is not None,
        "memories": prior[:5],
        "_records": records,
    }
    top = max(summaries, key=lambda s: s["cvss_score"] or 0, default=None)
    update(inv, advisory_ids=[s["id"] for s in summaries],
           title=f"{pkg} {cur or ''}: {top['summary']}" if top else f"{pkg}: no known advisories",
           report_patch={"research": {k: v for k, v in result.items() if k != "_records"}})
    return {"research": result, "advisory_ids": [s["id"] for s in summaries]}

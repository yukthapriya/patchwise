"""Code Analysis Agent: finds imports/call sites of the vulnerable package and traces reachability."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from ..llm import structured
from ..tools import repo as repo_tools
from .common import InvestigationState, emit, update

AGENT = "code_analysis"


class SiteVerdict(BaseModel):
    file: str
    line: int
    attacker_controlled_input: bool = Field(description="Can untrusted/external input reach the vulnerable argument?")
    reason: str


class CallSiteAssessment(BaseModel):
    sites: list[SiteVerdict]
    exploitability: Literal["likely", "possible", "unlikely"]
    rationale: str


def code_analysis(state: InvestigationState) -> InvestigationState:
    inv = state["investigation_id"]
    root = Path(state["workdir"])
    symbols = state["research"]["symbols"]
    ca = repo_tools.analyze(root, state["ecosystem"], state["package"], symbols)
    emit(inv, AGENT,
         f"Scanned {ca.files_scanned} files: {len(ca.imports)} imports, {len(ca.calls)} call sites, "
         f"{len(ca.vulnerable_calls)} using vulnerable APIs, {len(ca.reachable_paths)} reachable from entrypoints",
         {"vulnerable_calls": [{"file": u.file, "line": u.line, "code": u.code} for u in ca.vulnerable_calls[:10]],
          "reachable_paths": ca.reachable_paths[:5]})

    snippets = [{"file": u.file, "line": u.line, "symbol": u.symbol, "function": u.function,
                 "snippet": repo_tools.snippet(root, u.file, u.line)} for u in ca.vulnerable_calls[:8]]
    assessment = None
    if snippets:
        adv = state["research"]["insight"]
        assessment = structured(
            "You are a static-analysis expert doing taint review. Judge whether attacker-controlled data can reach "
            "each vulnerable call. Only use the code shown.",
            f"Vulnerability: {adv['impact_summary']}\nPreconditions: {adv['exploit_preconditions']}\n"
            f"Entrypoint paths reaching vulnerable code: {ca.reachable_paths[:5]}\n\nCall sites:\n" +
            "\n\n".join(f"{s['file']}:{s['line']} in {s['function']}\n{s['snippet']}" for s in snippets),
            CallSiteAssessment)
        if assessment:
            emit(inv, AGENT, f"Taint review: exploitation {assessment.exploitability}", assessment.model_dump())

    result = {**ca.to_dict(), "snippets": snippets,
              "assessment": assessment.model_dump() if assessment else None}
    update(inv, report_patch={"code": result})
    return {"code": result}

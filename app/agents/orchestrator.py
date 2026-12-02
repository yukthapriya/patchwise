"""Orchestrator Agent: prepares the workspace, locates the dependency, plans the run, routes."""
from __future__ import annotations

import re
from pathlib import Path

from ..tools import repo as repo_tools
from ..tools.advisories import normalize_ecosystem, normalize_name
from ..tools.github import token_for
from .common import InvestigationState, emit, update

AGENT = "orchestrator"


def plan(state: InvestigationState) -> InvestigationState:
    inv = state["investigation_id"]
    update(inv, status="running")
    emit(inv, AGENT, f"Cloning {state['repo']}" + (f" @ {state['ref']}" if state.get("ref") else ""))
    workdir = state.get("workdir")
    if not workdir or not Path(workdir).exists():
        workdir = str(repo_tools.clone(state["repo_url"], state.get("ref"), token_for(state.get("installation_id"))))

    deps = repo_tools.parse_manifests(Path(workdir))
    eco = normalize_ecosystem(state.get("ecosystem"))
    want = normalize_name(state["package"], eco)
    matches = [d for d in deps if d.ecosystem == eco and normalize_name(d.name, eco) == want]
    emit(inv, AGENT, f"Parsed {len(deps)} dependencies across manifests; {len(matches)} match {state['package']}",
         {"manifests": sorted({d.file for d in deps})})

    if not matches:
        update(inv, status="not_affected", summary=f"{state['package']} is not a direct dependency of this repository.")
        emit(inv, AGENT, "Package not found in any manifest — closing as not affected", level="warn")
        return {"workdir": workdir, "status": "not_affected", "plan": []}

    dep = sorted(matches, key=lambda d: (d.dev, d.version is None))[0]
    current = state.get("current_version") or dep.version
    steps = ["research", "code_analysis", "risk", "remediation", "validation", "human_approval", "create_pr"]
    emit(inv, AGENT, f"Plan: {' → '.join(steps)}",
         {"dependency": dep.__dict__, "current_version": current})
    update(inv, current_version=current, ecosystem=eco)
    return {"workdir": workdir, "dependency": dep.__dict__, "current_version": current, "ecosystem": eco,
            "plan": steps, "attempts": 0, "status": "running"}


def route_after_plan(state: InvestigationState) -> str:
    return "end" if state.get("status") == "not_affected" else "research"


def route_after_risk(state: InvestigationState) -> str:
    return "remediation" if state["risk"].get("decision") == "remediate" else "end"


def route_after_validation(state: InvestigationState, max_attempts: int) -> str:
    v = state["validation"]
    if v.get("passed"):
        return "human_approval"
    if state.get("attempts", 0) < max_attempts:
        return "remediation"
    return "end"


def branch_name(state: InvestigationState) -> str:
    adv = (state.get("advisory_ids") or ["fix"])[0]
    return f"patchwise/{re.sub(r'[^A-Za-z0-9._-]', '-', state['package'])}-{adv}".lower()

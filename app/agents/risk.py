"""Risk Agent: combines advisory severity with repository-specific evidence into a priority decision."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from ..llm import structured
from ..tools.cvss import parse_vector, severity_label
from .common import InvestigationState, emit, update

AGENT = "risk"


class RiskJudgement(BaseModel):
    exploitability: Literal["likely", "possible", "unlikely", "not_affected"]
    priority: Literal["P0", "P1", "P2", "P3"]
    rationale: str = Field(description="3-5 sentences citing concrete evidence from the repository")


def score(cvss: float | None, affected: bool, imported: bool, vulnerable_calls: int, reachable: int,
          dev_only: bool, network_vector: bool, llm_exploitability: str | None) -> tuple[float, str]:
    """Contextual risk 0-100: CVSS base adjusted by reachability evidence."""
    if not affected:
        return 0.0, "not_affected"
    s = (cvss if cvss is not None else 5.0) * 10
    factor = 0.35                          # dependency present but never imported
    if imported:
        factor = 0.6
    if vulnerable_calls:
        factor = 0.85
    if reachable:
        factor = 1.0 if network_vector else 0.95
    if dev_only:
        factor *= 0.4
    if llm_exploitability == "unlikely":
        factor *= 0.7
    elif llm_exploitability == "likely":
        factor = max(factor, 1.0)
    val = round(min(100.0, s * factor), 1)
    expl = "likely" if (reachable and vulnerable_calls) else "possible" if (imported or vulnerable_calls) else "unlikely"
    if llm_exploitability:
        expl = llm_exploitability
    return val, expl


def priority_of(v: float) -> str:
    return "P0" if v >= 85 else "P1" if v >= 65 else "P2" if v >= 35 else "P3"


def narrative(state: InvestigationState, top: dict, val: float, pri: str, expl: str) -> str:
    r, c, pkg = state["research"], state["code"], state["package"]
    cur = state.get("current_version") or "an unpinned version"
    if not r["affected"]:
        return f"{pkg} {cur} is outside the affected range of {top.get('id')}; no action needed."
    out = [f"{top.get('id')} ({top.get('cve') or 'no CVE'}) is rated {top.get('severity')} "
           f"(CVSS {top.get('cvss_score')}), and this repository pins {pkg} {cur}, which is in the affected range."]
    vc = c["vulnerable_calls"]
    if vc:
        sites = ", ".join(f"{u['file']}:{u['line']}" for u in vc[:3])
        out.append(f"The vulnerable API is called at {sites}.")
    elif c["imports"]:
        out.append(f"{pkg} is imported, but none of the advisory's vulnerable APIs are called directly.")
    else:
        out.append(f"{pkg} is never imported by first-party code, so exposure is limited to transitive use.")
    if c["reachable_paths"]:
        path = c["reachable_paths"][0]
        out.append(f"It is reachable from the entrypoint {path[0]} via {len(path) - 1} call(s), so external input "
                   f"can plausibly reach it.")
    if state["dependency"].get("dev"):
        out.append("It is a development-only dependency, which lowers production exposure.")
    out.append(f"Contextual risk {val}/100 ({pri}); exploitability judged {expl}.")
    return " ".join(out)


def risk(state: InvestigationState) -> InvestigationState:
    inv = state["investigation_id"]
    r, c = state["research"], state["code"]
    advs = r["advisories"]
    top = max(advs, key=lambda a: a.get("cvss_score") or 0, default={})
    vec = parse_vector(top.get("cvss_vector") or "")
    llm_expl = (c.get("assessment") or {}).get("exploitability")
    val, expl = score(top.get("cvss_score"), r["affected"], bool(c["imports"]), len(c["vulnerable_calls"]),
                      len(c["reachable_paths"]), bool(state["dependency"].get("dev")), vec.get("AV") == "N", llm_expl)
    pri = priority_of(val)
    evidence = [
        f"Advisory {top.get('id')} ({top.get('cve') or 'no CVE'}) CVSS {top.get('cvss_score')} {top.get('severity')}",
        f"Installed version {state.get('current_version') or 'unpinned'} {'is' if r['affected'] else 'is NOT'} in affected range",
        f"{len(c['imports'])} import(s), {len(c['vulnerable_calls'])} call(s) to vulnerable API",
        f"{len(c['reachable_paths'])} path(s) from an entrypoint (HTTP route/CLI/main) to vulnerable code",
    ]
    if state["dependency"].get("dev"):
        evidence.append("Dependency is development-only")

    judgement = None
    if r["affected"]:
        judgement = structured(
            "You are a vulnerability triage lead. Decide exploitability and priority from evidence only.",
            "Evidence:\n- " + "\n- ".join(evidence) + f"\n\nAdvisory impact: {r['insight']['impact_summary']}\n"
            f"Preconditions: {r['insight']['exploit_preconditions']}\nTaint review: {c.get('assessment')}\n"
            f"Heuristic contextual risk score: {val}/100 ({pri})",
            RiskJudgement)
    if judgement:
        expl, pri = judgement.exploitability, judgement.priority
        rationale = judgement.rationale
    else:
        rationale = narrative(state, top, val, pri, expl)

    decision = "remediate" if r["affected"] and r.get("fix_version") else "not_affected" if not r["affected"] else "no_fix"
    result = {"score": val, "priority": pri, "exploitability": expl, "severity": top.get("severity") or severity_label(top.get("cvss_score")),
              "cvss": top.get("cvss_score"), "evidence": evidence, "rationale": rationale, "decision": decision,
              "llm": judgement is not None}
    emit(inv, AGENT, f"Risk {val}/100 · {pri} · exploitability {expl} → {decision}", result)
    status = {"remediate": "running", "not_affected": "not_affected", "no_fix": "needs_human"}[decision]
    update(inv, risk_score=val, severity=result["severity"], status=status,
           summary=rationale if decision != "remediate" else None, report_patch={"risk": result})
    return {"risk": result, "status": status}

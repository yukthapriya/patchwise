"""Integration test: full LangGraph run with LLM responses + sandbox stubbed.

Requires PostgreSQL with pgvector (DATABASE_URL). Exercises the LLM code paths of every agent,
human-in-the-loop interrupt/resume, and the local-patch PR fallback."""
import os
import subprocess
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="needs Postgres (DATABASE_URL)")

FIXTURE_REPO = Path(__file__).parent / "fixtures" / "vulnerable_app"


@pytest.fixture
def repo_path(tmp_path):
    dst = tmp_path / "origin"
    subprocess.run(["cp", "-r", str(FIXTURE_REPO), str(dst)], check=True)
    for cmd in (["git", "init", "-q", "-b", "main"], ["git", "add", "-A"],
                ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"]):
        subprocess.run(cmd, cwd=dst, check=True)
    return dst


def test_full_pipeline_with_llm(monkeypatch, repo_path):
    os.environ["ADVISORY_SOURCE"] = "fixtures"
    from app.config import get_settings
    get_settings.cache_clear()
    from app import llm
    from app.agents import code_analysis, remediation, research, risk
    from app.db import Investigation, init_db, session
    from app.graph import build_graph
    from app.tools import registry, sandbox
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    init_db()
    calls = []

    def fake_structured(system, user, schema):
        calls.append(schema.__name__)
        if schema is research.ResearchInsight:
            return schema(impact_summary="FullLoader lets attackers run code.", vulnerable_functions=["full_load"],
                          exploit_preconditions=["untrusted YAML reaches FullLoader"], upgrade_notes="none")
        if schema is code_analysis.CallSiteAssessment:
            return schema(sites=[code_analysis.SiteVerdict(file="svc/loader.py", line=5,
                                                           attacker_controlled_input=True, reason="HTTP body")],
                          exploitability="likely", rationale="request body flows into yaml.load")
        if schema is risk.RiskJudgement:
            return schema(exploitability="likely", priority="P0", rationale="Reachable RCE from /upload.")
        if schema is remediation.RemediationPlan:
            return schema(edits=[remediation.Edit(file="svc/loader.py",
                                                  search="yaml.load(text, Loader=yaml.FullLoader)",
                                                  replace="yaml.safe_load(text)")],
                          test_file_path="tests/security/test_yaml_rce.py",
                          test_file_content="def test_ok():\n    assert True\n", explanation="Use safe_load.")
        raise AssertionError(schema)

    for mod in (research, code_analysis, risk, remediation):
        monkeypatch.setattr(mod, "structured", fake_structured)
    monkeypatch.setattr(registry, "releases", lambda eco, name: ("5.3.1", "5.4", "5.4.1", "6.0.2"))

    def fake_run(workdir, command, network="none", timeout=None):
        out = "Name: PyYAML\nVersion: 5.4\n" if "pip show" in command else "ok"
        code = 1 if ("pytest" in command and "pyyaml==5.3.1" in Path(workdir, ".marker").read_text(errors="ignore").lower()
                     if Path(workdir, ".marker").exists() else False) else 0
        if "install -q pyyaml==" in command.lower():
            Path(workdir, ".marker").write_text(command)
        return sandbox.ExecResult(command, code, out, "", 0.01, network)

    monkeypatch.setattr(sandbox, "run", fake_run)

    inv_id = str(uuid.uuid4())
    with session() as s:
        s.add(Investigation(id=inv_id, repo="fixture", repo_url=str(repo_path), ecosystem="PyPI", package="PyYAML",
                            status="queued"))
    graph = build_graph(InMemorySaver())
    cfg = {"configurable": {"thread_id": inv_id}}
    out = graph.invoke({"investigation_id": inv_id, "repo": "fixture", "repo_url": str(repo_path),
                        "ecosystem": "PyPI", "package": "PyYAML", "advisory_ids": []}, cfg)
    assert "__interrupt__" in out
    assert out["risk"]["priority"] == "P0" and out["risk"]["llm"]
    assert out["remediation"]["fix_version"] == "5.4"
    assert "yaml.safe_load(text)" in out["remediation"]["diff"]
    assert out["validation"]["passed"]
    assert out["validation"]["red_green"]["test_failed_on_vulnerable"]
    assert set(calls) == {"ResearchInsight", "CallSiteAssessment", "RiskJudgement", "RemediationPlan"}

    final = graph.invoke(Command(resume={"approved": True, "by": "tester"}), cfg)
    assert final["status"] == "patch_ready"
    with session() as s:
        inv = s.get(Investigation, inv_id)
        assert inv.status == "patch_ready" and inv.report["pr"]["branch"].startswith("patchwise/pyyaml-")
        assert any(e.agent == "approval" for e in inv.events)
    assert llm.embed("hello") and len(llm.embed("hello")) == get_settings().embedding_dim

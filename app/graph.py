"""LangGraph orchestration: the investigation state machine + durable Postgres checkpoints."""
from __future__ import annotations

import logging
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command

from .agents.approval import create_pr, human_approval, route_after_approval
from .agents.code_analysis import code_analysis
from .agents.common import InvestigationState, emit, update
from .agents.orchestrator import plan, route_after_plan, route_after_risk, route_after_validation
from .agents.remediation import remediation
from .agents.research import research
from .agents.risk import risk
from .agents.validation import validation
from .config import get_settings
from .db import Investigation, psycopg_url, session
from .tools import repo as repo_tools

log = logging.getLogger(__name__)


def build_graph(checkpointer=None):
    s = get_settings()
    g = StateGraph(InvestigationState)
    g.add_node("orchestrator", plan)
    g.add_node("research", research)
    g.add_node("code_analysis", code_analysis)
    g.add_node("risk", risk)
    g.add_node("remediation", remediation)
    g.add_node("validation", validation)
    g.add_node("human_approval", human_approval)
    g.add_node("create_pr", create_pr)

    g.add_edge(START, "orchestrator")
    g.add_conditional_edges("orchestrator", route_after_plan, {"research": "research", "end": END})
    g.add_edge("research", "code_analysis")
    g.add_edge("code_analysis", "risk")
    g.add_conditional_edges("risk", route_after_risk, {"remediation": "remediation", "end": END})
    g.add_edge("remediation", "validation")
    g.add_conditional_edges("validation", partial(route_after_validation, max_attempts=s.max_remediation_attempts),
                            {"human_approval": "human_approval", "remediation": "remediation", "end": END})
    g.add_conditional_edges("human_approval", route_after_approval, {"create_pr": "create_pr", "end": END})
    g.add_edge("create_pr", END)
    return g.compile(checkpointer=checkpointer)


class Runner:
    """Executes graph runs on a worker pool. Checkpoints live in Postgres, so a run paused for
    human approval survives restarts and can be resumed from any replica."""

    def __init__(self):
        from langgraph.checkpoint.postgres import PostgresSaver
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        self.pool = ConnectionPool(psycopg_url(), max_size=10, open=True,
                                   kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row})
        self.saver = PostgresSaver(self.pool)
        self.saver.setup()
        self.graph = build_graph(self.saver)
        self.executor = ThreadPoolExecutor(max_workers=get_settings().max_concurrent_runs,
                                           thread_name_prefix="investigation")

    def _config(self, inv_id: str) -> dict[str, Any]:
        return {"configurable": {"thread_id": inv_id}, "recursion_limit": 40}

    def _guard(self, inv_id: str, fn):
        try:
            out = fn()
            st = self.graph.get_state(self._config(inv_id))
            values = st.values or {}
            if not st.next and values.get("workdir") and values.get("status") not in ("awaiting_approval",):
                repo_tools.cleanup(Path(values["workdir"]))
            if values.get("status") == "running" and not st.next:  # graph ended without a terminal status
                update(inv_id, status="needs_human")
            return out
        except Exception as exc:
            log.exception("investigation %s failed", inv_id)
            emit(inv_id, "orchestrator", f"Run failed: {exc}", {"traceback": traceback.format_exc()[-3000:]},
                 level="error")
            update(inv_id, status="failed", error=str(exc)[:2000])

    def initial_state(self, inv_id: str) -> InvestigationState:
        with session() as s:
            inv = s.get(Investigation, inv_id)
            return {"investigation_id": inv.id, "repo": inv.repo, "repo_url": inv.repo_url, "ref": inv.ref,
                    "installation_id": inv.installation_id, "ecosystem": inv.ecosystem or "PyPI",
                    "package": inv.package, "current_version": inv.current_version,
                    "advisory_ids": inv.advisory_ids or []}

    def start(self, inv_id: str, wait: bool = False):
        fut = self.executor.submit(self._guard, inv_id,
                                   lambda: self.graph.invoke(self.initial_state(inv_id), self._config(inv_id)))
        return fut.result() if wait else fut

    def resume(self, inv_id: str, decision: dict[str, Any], wait: bool = False):
        fut = self.executor.submit(self._guard, inv_id,
                                   lambda: self.graph.invoke(Command(resume=decision), self._config(inv_id)))
        return fut.result() if wait else fut

    def pending_interrupt(self, inv_id: str) -> dict[str, Any] | None:
        st = self.graph.get_state(self._config(inv_id))
        for task in st.tasks or ():
            for it in task.interrupts or ():
                return it.value
        return None


_runner: Runner | None = None


def runner() -> Runner:
    global _runner
    if _runner is None:
        _runner = Runner()
    return _runner

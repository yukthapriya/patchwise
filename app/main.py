"""HTTP API, GitHub webhook receiver and dashboard."""
from __future__ import annotations

import hmac
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from starlette.concurrency import run_in_threadpool

from . import service
from .config import get_settings
from .db import Investigation, engine, init_db, session
from .graph import runner
from .llm import llm_available
from .tools import github as gh

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("patchwise")
STATIC = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    runner()
    service.recover()
    yield


app = FastAPI(title="Patchwise", version="1.0.0", lifespan=lifespan,
              description="AI agents that investigate dependency vulnerabilities and propose verified fixes.")
app.mount("/static", StaticFiles(directory=STATIC), name="static")


def require_token(authorization: str | None = Header(default=None)) -> str:
    expected = get_settings().admin_token
    supplied = (authorization or "").removeprefix("Bearer ").strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(401, "invalid or missing bearer token")
    return "admin"


# ------------------------------------------------------------------ models

class NewInvestigation(BaseModel):
    repo_url: str = Field(examples=["https://github.com/acme/api"])
    package: str
    ecosystem: str | None = "PyPI"
    version: str | None = None
    advisory_ids: list[str] | None = None
    ref: str | None = None


class NewScan(BaseModel):
    repo_url: str
    ref: str | None = None


class Decision(BaseModel):
    approved: bool
    comment: str | None = None
    by: str | None = None


# ------------------------------------------------------------------ routes

@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    s = get_settings()
    with engine().connect() as c:
        c.execute(text("select 1"))
    return {"status": "ok", "llm": llm_available(), "model": s.openai_model if llm_available() else None,
            "sandbox": s.sandbox_mode, "advisory_source": s.advisory_source,
            "github": "app" if s.github_app_id else ("token" if s.github_token else "none")}


@app.get("/api/stats", dependencies=[Depends(require_token)])
def stats() -> dict[str, Any]:
    with session() as s:
        rows = s.execute(select(Investigation.status, func.count()).group_by(Investigation.status)).all()
        sev = s.execute(select(Investigation.severity, func.count()).group_by(Investigation.severity)).all()
    return {"by_status": dict(rows), "by_severity": {k or "unknown": v for k, v in sev}}


@app.get("/api/investigations", dependencies=[Depends(require_token)])
def list_investigations(status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    with session() as s:
        q = select(Investigation).order_by(Investigation.created_at.desc()).limit(min(limit, 500))
        if status:
            q = q.where(Investigation.status == status)
        out = []
        for inv in s.execute(q).scalars():
            d = inv.to_dict()
            d.pop("report", None)
            d.pop("patch", None)
            out.append(d)
        return out


@app.get("/api/investigations/{inv_id}", dependencies=[Depends(require_token)])
def get_investigation(inv_id: str) -> dict[str, Any]:
    with session() as s:
        inv = s.get(Investigation, inv_id)
        if not inv:
            raise HTTPException(404, "not found")
        d = inv.to_dict(with_events=True)
    d["pending_approval"] = runner().pending_interrupt(inv_id) if d["status"] == "awaiting_approval" else None
    return d


@app.get("/api/investigations/{inv_id}/patch", dependencies=[Depends(require_token)])
def get_patch(inv_id: str):
    with session() as s:
        inv = s.get(Investigation, inv_id)
        if not inv or not inv.patch:
            raise HTTPException(404, "no patch")
        return PlainTextResponse(inv.patch, media_type="text/x-diff",
                                 headers={"Content-Disposition": f'attachment; filename="patchwise-{inv_id[:8]}.patch"'})


@app.post("/api/investigations", status_code=201, dependencies=[Depends(require_token)])
async def new_investigation(body: NewInvestigation):
    inv, created = await run_in_threadpool(service.create_investigation, body.repo_url, body.package, body.ecosystem,
                                           body.version, body.advisory_ids, body.ref)
    return JSONResponse(inv, status_code=201 if created else 200)


@app.post("/api/scans", dependencies=[Depends(require_token)])
async def new_scan(body: NewScan):
    try:
        return await run_in_threadpool(service.scan_repository, body.repo_url, body.ref)
    except RuntimeError as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/investigations/{inv_id}/decision")
def decide(inv_id: str, body: Decision, actor: str = Depends(require_token)):
    with session() as s:
        inv = s.get(Investigation, inv_id)
        if not inv:
            raise HTTPException(404, "not found")
        if inv.status != "awaiting_approval":
            raise HTTPException(409, f"investigation is {inv.status}, not awaiting approval")
        inv.status = "approved" if body.approved else "rejected"
    runner().resume(inv_id, {"approved": body.approved, "comment": body.comment, "by": body.by or actor})
    return {"ok": True}


@app.post("/api/investigations/{inv_id}/retry", dependencies=[Depends(require_token)])
def retry(inv_id: str):
    with session() as s:
        inv = s.get(Investigation, inv_id)
        if not inv:
            raise HTTPException(404, "not found")
        if inv.status not in ("failed", "needs_human", "rejected"):
            raise HTTPException(409, f"cannot retry a {inv.status} investigation")
        new = Investigation(repo=inv.repo, repo_url=inv.repo_url, ref=inv.ref, installation_id=inv.installation_id,
                            ecosystem=inv.ecosystem, package=inv.package, current_version=inv.current_version,
                            advisory_ids=inv.advisory_ids, title=inv.title, source="retry", status="queued")
        s.add(new)
        s.flush()
        new_id = new.id
    runner().start(new_id)
    return {"id": new_id}


# ------------------------------------------------------------------ GitHub webhooks

@app.post("/api/webhooks/github")
async def github_webhook(request: Request, background: BackgroundTasks,
                         x_github_event: str = Header(default=""),
                         x_hub_signature_256: str | None = Header(default=None)):
    body = await request.body()
    if not gh.verify_signature(body, x_hub_signature_256, get_settings().github_webhook_secret):
        raise HTTPException(401, "bad signature")
    payload = json.loads(body or b"{}")
    inst = (payload.get("installation") or {}).get("id")
    if x_github_event == "ping":
        return {"pong": True}
    if not get_settings().auto_investigate_webhooks:
        return {"ignored": "auto investigation disabled"}

    if x_github_event == "dependabot_alert" and payload.get("action") in ("created", "reopened", "reintroduced"):
        alert, repo = payload["alert"], payload["repository"]
        pkg = alert["dependency"]["package"]
        adv = alert["security_advisory"]
        background.add_task(service.create_investigation, repo["clone_url"].removesuffix(".git"), pkg["name"],
                            pkg["ecosystem"], None, [adv["ghsa_id"]], None, inst, "webhook")
        return {"queued": pkg["name"]}

    if x_github_event in ("installation", "installation_repositories") and payload.get("action") in ("created", "added"):
        repos = payload.get("repositories") or payload.get("repositories_added") or []
        for r in repos:
            background.add_task(service.scan_repository, f"https://github.com/{r['full_name']}", None, inst, "webhook")
        return {"scanning": [r["full_name"] for r in repos]}

    if x_github_event == "push":
        repo = payload["repository"]
        if payload.get("ref") == f"refs/heads/{repo.get('default_branch')}":
            touched = {f for c in payload.get("commits", []) for f in c.get("added", []) + c.get("modified", [])}
            if any(f.endswith(("requirements.txt", "pyproject.toml", "package.json", "package-lock.json")) for f in touched):
                background.add_task(service.scan_repository, repo["clone_url"].removesuffix(".git"), None, inst, "webhook")
                return {"scanning": repo["full_name"]}
    return {"ignored": x_github_event}

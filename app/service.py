"""Application service layer: creating investigations, scanning repositories, recovery."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import select

from .db import Investigation, session
from .graph import runner
from .tools import advisories as adv_tools
from .tools import github as gh
from .tools import repo as repo_tools

log = logging.getLogger(__name__)
OPEN_STATES = ("queued", "running", "awaiting_approval", "approved")


def repo_label(repo_url: str) -> str:
    return gh.parse_repo(repo_url) or Path(repo_url.rstrip("/")).name


def create_investigation(repo_url: str, package: str, ecosystem: str | None = None, version: str | None = None,
                         advisory_ids: list[str] | None = None, ref: str | None = None,
                         installation_id: int | None = None, source: str = "manual",
                         start: bool = True) -> tuple[dict, bool]:
    """Returns (investigation, created). De-duplicates against open investigations."""
    eco = adv_tools.normalize_ecosystem(ecosystem)
    label = repo_label(repo_url)
    with session() as s:
        existing = s.execute(select(Investigation).where(
            Investigation.repo == label, Investigation.package == package,
            Investigation.status.in_(OPEN_STATES))).scalars().first()
        if existing:
            return existing.to_dict(), False
        inv = Investigation(repo=label, repo_url=repo_url, ref=ref, installation_id=installation_id, ecosystem=eco,
                            package=package, current_version=version, advisory_ids=advisory_ids or [],
                            title=f"{package}: investigating", source=source, status="queued")
        s.add(inv)
        s.flush()
        data = inv.to_dict()
    if start:
        runner().start(data["id"])
    return data, True


def scan_repository(repo_url: str, ref: str | None = None, installation_id: int | None = None,
                    source: str = "scan") -> dict:
    """Find every pinned dependency with a known advisory and open one investigation per package."""
    token = gh.token_for(installation_id) if gh.parse_repo(repo_url) else None
    root = repo_tools.clone(repo_url, ref, token)
    try:
        deps = repo_tools.parse_manifests(root)
    finally:
        repo_tools.cleanup(root)
    pinned = sorted({(d.ecosystem, d.name, d.version) for d in deps if d.version})
    hits = adv_tools.query_batch(pinned) if pinned else {}
    created, existing = [], []
    for (eco, name, ver), ids in hits.items():
        if not ids:
            continue
        inv, is_new = create_investigation(repo_url, name, eco, ver, ids, ref, installation_id, source)
        (created if is_new else existing).append(inv)
    return {"dependencies": len(deps), "pinned": len(pinned),
            "unpinned": sorted({d.name for d in deps if not d.version}),
            "vulnerable": sum(1 for v in hits.values() if v), "created": created, "existing": existing}


def recover() -> None:
    """Resume runs interrupted by a restart (state is checkpointed in Postgres)."""
    r = runner()
    with session() as s:
        ids = s.execute(select(Investigation.id).where(Investigation.status.in_(("queued", "running")))).scalars().all()
    for inv_id in ids:
        st = r.graph.get_state(r._config(inv_id))
        if st.next:
            log.info("resuming %s at %s", inv_id, st.next)
            r.executor.submit(r._guard, inv_id, lambda i=inv_id: r.graph.invoke(None, r._config(i)))
        else:
            r.start(inv_id)

"""Package registry lookups (PyPI / npm) — which versions actually exist and are installable."""
from __future__ import annotations

import logging
from functools import lru_cache

import httpx

from .versions import compare, sort_versions

log = logging.getLogger(__name__)


@lru_cache(maxsize=512)
def releases(ecosystem: str, name: str) -> tuple[str, ...]:
    """Non-yanked, non-prerelease versions, ascending. Empty tuple if the registry is unreachable."""
    try:
        with httpx.Client(timeout=20, headers={"User-Agent": "patchwise/1.0"}) as c:
            if ecosystem == "npm":
                r = c.get(f"https://registry.npmjs.org/{name}", headers={"Accept": "application/vnd.npm.install-v1+json"})
                r.raise_for_status()
                vs = [v for v in r.json().get("versions", {}) if "-" not in v]
            else:
                r = c.get(f"https://pypi.org/pypi/{name}/json")
                r.raise_for_status()
                vs = []
                for v, files in r.json().get("releases", {}).items():
                    if files and not all(f.get("yanked") for f in files):
                        try:
                            from packaging.version import Version
                            if not Version(v).is_prerelease:
                                vs.append(v)
                        except Exception:
                            continue
        return tuple(sort_versions(vs, ecosystem))
    except Exception as exc:
        log.warning("registry lookup failed for %s/%s: %s", ecosystem, name, exc)
        return ()


def safe_candidates(ecosystem: str, name: str, current: str | None, minimal_fix: str, advisories: list[dict],
                    is_affected) -> list[str]:
    """Ordered upgrade candidates: minimal fix, newest in the same major line, newest overall."""
    rel = [v for v in releases(ecosystem, name) if compare(v, minimal_fix, ecosystem) >= 0
           and not any(is_affected(v, a.get("affected", []), name, ecosystem) for a in advisories)]
    if not rel:
        return [minimal_fix]
    out = [rel[0]]
    major = minimal_fix.split(".")[0]
    same = [v for v in rel if v.split(".")[0] == major]
    for v in (same[-1] if same else None, rel[-1]):
        if v and v not in out:
            out.append(v)
    return out

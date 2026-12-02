"""Vulnerability intelligence: OSV.dev (aggregates GHSA, PyPA, npm, NVD aliases)."""
from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx

from ..config import get_settings
from .cvss import base_score, severity_label
from .versions import is_affected

log = logging.getLogger(__name__)
FIXTURE = Path(__file__).resolve().parent.parent / "data" / "advisories_fixture.json"

ECOSYSTEM_ALIASES = {"pip": "PyPI", "pypi": "PyPI", "python": "PyPI", "npm": "npm", "node": "npm",
                     "javascript": "npm"}


def normalize_ecosystem(eco: str | None) -> str:
    return ECOSYSTEM_ALIASES.get((eco or "").lower(), eco or "PyPI")


def normalize_name(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


@lru_cache
def _fixtures() -> list[dict[str, Any]]:
    return json.loads(FIXTURE.read_text())


def _client() -> httpx.Client:
    return httpx.Client(timeout=30, headers={"User-Agent": "patchwise/1.0"})


def query_package(ecosystem: str, name: str, version: str | None) -> list[dict[str, Any]]:
    """All advisories affecting `name@version` (or the package at large if version is None)."""
    ecosystem = normalize_ecosystem(ecosystem)
    s = get_settings()
    if s.advisory_source == "fixtures":
        out = []
        for v in _fixtures():
            names = {normalize_name(a["package"]["name"], ecosystem) for a in v["affected"]
                     if a["package"]["ecosystem"].lower() == ecosystem.lower()}
            if normalize_name(name, ecosystem) in names and (
                    version is None or is_affected(version, v["affected"], name, ecosystem)):
                out.append(v)
        return out
    payload: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    if version:
        payload["version"] = version
    vulns: list[dict[str, Any]] = []
    with _client() as c:
        page = None
        while True:
            if page:
                payload["page_token"] = page
            r = c.post(f"{s.osv_api}/query", json=payload)
            r.raise_for_status()
            data = r.json()
            vulns += data.get("vulns", [])
            page = data.get("next_page_token")
            if not page:
                break
    # /query returns abbreviated records for big result sets; hydrate each
    return [get_vuln(v["id"]) or v for v in vulns if not v.get("withdrawn")]


def get_vuln(vuln_id: str) -> dict[str, Any] | None:
    s = get_settings()
    if s.advisory_source == "fixtures":
        for v in _fixtures():
            if v["id"] == vuln_id or vuln_id in v.get("aliases", []):
                return v
        return None
    with _client() as c:
        r = c.get(f"{s.osv_api}/vulns/{vuln_id}")
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()


def query_batch(deps: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
    """deps: (ecosystem, name, version) -> advisory ids. Uses OSV /querybatch."""
    s = get_settings()
    if s.advisory_source == "fixtures":
        return {d: [v["id"] for v in query_package(*d)] for d in deps}
    out: dict[tuple[str, str, str], list[str]] = {}
    with _client() as c:
        for i in range(0, len(deps), 500):
            chunk = deps[i:i + 500]
            body = {"queries": [{"package": {"ecosystem": normalize_ecosystem(e), "name": n}, "version": v}
                                for e, n, v in chunk]}
            r = c.post(f"{s.osv_api}/querybatch", json=body)
            r.raise_for_status()
            for dep, res in zip(chunk, r.json().get("results", [])):
                out[dep] = [v["id"] for v in res.get("vulns", [])]
    return out


_SYMBOL_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)(?:\(\))?`")


def summarize(v: dict[str, Any]) -> dict[str, Any]:
    """Flatten an OSV record into what the agents need."""
    cvss_vec = next((s["score"] for s in v.get("severity", []) if s.get("type", "").startswith("CVSS_V3")), None)
    score = base_score(cvss_vec) if cvss_vec else None
    label = (v.get("database_specific", {}) or {}).get("severity", "")
    label = {"MODERATE": "medium"}.get(label.upper(), label.lower()) if label else severity_label(score)
    symbols = set(v.get("x_vulnerable_symbols", []))
    for aff in v.get("affected", []):
        for imp in (aff.get("ecosystem_specific", {}) or {}).get("imports", []):
            symbols.update(imp.get("symbols", []))
    symbols.update(m.split(".")[-1] for m in _SYMBOL_RE.findall(v.get("details", "")) if len(m) > 2)
    return {
        "id": v["id"],
        "aliases": v.get("aliases", []),
        "cve": next((a for a in v.get("aliases", []) if a.startswith("CVE-")), None),
        "summary": v.get("summary") or v.get("details", "")[:160],
        "details": v.get("details", ""),
        "cvss_vector": cvss_vec,
        "cvss_score": score,
        "severity": label or "unknown",
        "cwes": (v.get("database_specific", {}) or {}).get("cwe_ids", []),
        "references": [r["url"] for r in v.get("references", [])][:8],
        "symbols": sorted(symbols),
        "affected": v.get("affected", []),
    }

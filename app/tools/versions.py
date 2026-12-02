"""Version comparison and OSV affected-range evaluation for PyPI and npm."""
from __future__ import annotations

import re
from functools import cmp_to_key
from typing import Any, Iterable

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+.*)?$")


def _semver_key(v: str):
    m = _SEMVER.match(v.strip())
    if not m:
        raise ValueError(f"bad semver: {v}")
    major, minor, patch, pre = m.groups()
    nums = (int(major), int(minor or 0), int(patch or 0))
    if pre is None:
        return nums, (1,)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return nums, (0,) + parts


def compare(a: str, b: str, ecosystem: str = "PyPI") -> int:
    """Return -1/0/1. Ecosystem-aware, tolerant of odd strings."""
    if ecosystem.lower() == "npm":
        ka, kb = _semver_key(a), _semver_key(b)
    else:
        try:
            ka, kb = Version(a), Version(b)
        except InvalidVersion:
            ka, kb = _semver_key(a), _semver_key(b)
    return (ka > kb) - (ka < kb)


def sort_versions(versions: Iterable[str], ecosystem: str) -> list[str]:
    return sorted(set(versions), key=cmp_to_key(lambda a, b: compare(a, b, ecosystem)))


def _in_range(version: str, events: list[dict[str, str]], ecosystem: str) -> bool:
    """OSV range semantics: ordered introduced/fixed/last_affected events."""
    affected = False
    for ev in events:  # OSV events are ordered by version already; evaluate as intervals
        if "introduced" in ev:
            intro = ev["introduced"]
            if intro == "0" or compare(version, intro, ecosystem) >= 0:
                affected = True
        elif "fixed" in ev:
            if compare(version, ev["fixed"], ecosystem) >= 0:
                affected = False
        elif "last_affected" in ev:
            if compare(version, ev["last_affected"], ecosystem) > 0:
                affected = False
    return affected


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def is_affected(version: str, affected: list[dict[str, Any]], package: str, ecosystem: str) -> bool:
    for entry in affected:
        pkg = entry.get("package", {})
        if _norm(pkg.get("name", "")) != _norm(package) or pkg.get("ecosystem", "").lower() != ecosystem.lower():
            continue
        if version in entry.get("versions", []):
            return True
        for r in entry.get("ranges", []):
            if r.get("type") in ("ECOSYSTEM", "SEMVER") and _in_range(version, r.get("events", []), ecosystem):
                return True
    return False


def fixed_versions(affected: list[dict[str, Any]], package: str, ecosystem: str) -> list[str]:
    out: list[str] = []
    for entry in affected:
        pkg = entry.get("package", {})
        if _norm(pkg.get("name", "")) != _norm(package):
            continue
        for r in entry.get("ranges", []):
            out += [ev["fixed"] for ev in r.get("events", []) if "fixed" in ev]
    return sort_versions(out, ecosystem)


def choose_fix_version(current: str | None, advisories: list[dict[str, Any]], package: str,
                       ecosystem: str) -> str | None:
    """Smallest version that is >= current and not affected by ANY of the advisories.

    Prefers a candidate in the same major line (least breaking upgrade)."""
    candidates: list[str] = []
    for adv in advisories:
        candidates += fixed_versions(adv.get("affected", []), package, ecosystem)
    candidates = sort_versions(candidates, ecosystem)
    if current:
        candidates = [c for c in candidates if compare(c, current, ecosystem) > 0]
    safe = [c for c in candidates
            if not any(is_affected(c, a.get("affected", []), package, ecosystem) for a in advisories)]
    if not safe:
        return None
    if current:
        try:
            major = _semver_key(current)[0][0] if ecosystem.lower() == "npm" else Version(current).major
            same = [c for c in safe if (_semver_key(c)[0][0] if ecosystem.lower() == "npm" else Version(c).major) == major]
            if same:
                return same[0]
        except Exception:
            pass
    return safe[0]

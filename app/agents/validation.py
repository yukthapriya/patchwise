"""Validation Agent: proves the fix in an isolated sandbox.

1. Static check: the new version is outside every advisory's affected range.
2. Sandbox: install patched dependencies, confirm the installed version, run the full test suite offline.
3. Red/green proof: re-install the vulnerable version and confirm the new security test FAILS on it.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

from ..tools import sandbox
from ..tools.versions import compare, is_affected
from .common import InvestigationState, emit, update

AGENT = "validation"


def _installed_version(out: str, ecosystem: str, package: str) -> str | None:
    if ecosystem == "npm":
        m = re.search(rf"{re.escape(package)}@(\S+)", out)
    else:
        m = re.search(r"^Version:\s*(\S+)", out, re.M)
    return m.group(1) if m else None


def validation(state: InvestigationState) -> InvestigationState:
    inv, eco, pkg = state["investigation_id"], state["ecosystem"], state["package"]
    root = Path(state["workdir"])
    fix = state["remediation"]["fix_version"]
    records = state["research"].get("_records", [])
    steps: list[dict] = []
    still = [r["id"] for r in records if is_affected(fix, r.get("affected", []), pkg, eco)]
    steps.append({"label": "static advisory re-check", "ok": not still,
                  "detail": "fixed version outside all affected ranges" if not still else f"still affected: {still}"})
    emit(inv, AGENT, steps[-1]["detail"], level="info" if not still else "error")

    has_tests = bool(state["code"].get("test_files")) or bool(state["remediation"].get("test_file"))
    dep_file = state["dependency"]["file"]
    if eco == "npm":
        plan = sandbox.npm_validation_plan(pkg, has_tests, (root / "package-lock.json").exists())
    else:
        plan = sandbox.python_validation_plan(dep_file, pkg, has_tests)

    installed = None
    tests_ok = True
    for label, cmd, net in plan:
        r = sandbox.run(root, cmd, network=net)
        ok = r.ok() or (label.startswith("run test") and r.exit_code == 5)  # pytest: no tests collected
        if label.startswith("verify"):
            installed = _installed_version(r.stdout, eco, pkg)
            ok = ok and installed is not None and compare(installed, fix, eco) >= 0
        if label.startswith("run test"):
            tests_ok = ok
        steps.append({"label": label, "ok": ok, **r.to_dict()})
        emit(inv, AGENT, f"{'✓' if ok else '✗'} {label} ({r.duration_s}s, network={r.network})",
             {"exit_code": r.exit_code, "tail": (r.stdout + r.stderr)[-1500:]}, level="info" if ok else "error")
        if not ok:
            break

    # red/green: does the new security test actually detect the vulnerable version?
    red_green = None
    cur = state.get("current_version")
    test_file = state["remediation"].get("test_file")
    if all(s["ok"] for s in steps) and cur and test_file and eco == "PyPI":
        r1 = sandbox.run(root, f".pwvenv/bin/pip install -q {shlex.quote(pkg)}=={shlex.quote(cur)}",
                         network=sandbox.get_settings().sandbox_install_network)
        r2 = sandbox.run(root, f".pwvenv/bin/python -m pytest -q -p no:cacheprovider {shlex.quote(test_file)}",
                         network="none") if r1.ok() else None
        r3 = sandbox.run(root, f".pwvenv/bin/pip install -q {shlex.quote(pkg)}=={shlex.quote(installed or fix)}",
                         network=sandbox.get_settings().sandbox_install_network)
        if r2 is not None:
            red_green = {"vulnerable_version": cur, "test_failed_on_vulnerable": r2.exit_code != 0,
                         "output_tail": (r2.stdout + r2.stderr)[-1500:], "restored": r3.ok()}
            emit(inv, AGENT, ("✓ security test FAILS on vulnerable " if red_green["test_failed_on_vulnerable"]
                              else "⚠ security test still passes on vulnerable ") + f"{pkg}=={cur}", red_green,
                 level="info" if red_green["test_failed_on_vulnerable"] else "warn")
        else:
            emit(inv, AGENT, f"Could not install vulnerable {pkg}=={cur} for red/green check (skipped)",
                 {"stderr": r1.stderr[-800:]}, level="warn")

    passed = all(s["ok"] for s in steps)
    failing = next((s for s in steps if not s["ok"]), None)
    feedback = None
    if failing:
        feedback = f"Step '{failing['label']}' failed. " + (failing.get("stderr", "") + failing.get("stdout", ""))[-2500:]
    result = {"passed": passed, "installed_version": installed, "tests_ok": tests_ok, "steps": steps,
              "red_green": red_green, "feedback": feedback, "attempt": state.get("attempts", 1)}
    emit(inv, AGENT, "Validation passed — ready for human review" if passed else "Validation failed",
         {"installed_version": installed}, level="info" if passed else "error")
    status = "awaiting_approval" if passed else (
        "running" if state.get("attempts", 1) < sandbox.get_settings().max_remediation_attempts else "needs_human")
    update(inv, status=status, report_patch={"validation": result},
           error=None if passed else (feedback or "")[:2000])
    return {"validation": result, "status": status}

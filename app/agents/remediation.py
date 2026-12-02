"""Remediation Agent: upgrades the dependency, adapts code, and writes a security regression test."""
from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, Field

from ..llm import structured
from ..tools import repo as repo_tools
from ..tools.advisories import normalize_name
from ..tools.versions import compare
from .common import InvestigationState, emit, update

AGENT = "remediation"
PROBES = Path(__file__).resolve().parent.parent / "data" / "exploit_probes"


class Edit(BaseModel):
    file: str = Field(description="Repository-relative path")
    search: str = Field(description="Exact existing text to replace (must occur verbatim in the file)")
    replace: str


class RemediationPlan(BaseModel):
    edits: list[Edit] = Field(description="Minimal source edits needed beyond the version bump (may be empty)")
    test_file_path: str = Field(description="Path for a new pytest/jest regression test")
    test_file_content: str = Field(description="Test that FAILS on the vulnerable version and PASSES once fixed. "
                                               "Must run offline and not depend on app secrets.")
    explanation: str


# ------------------------------------------------------------------ manifest bumps

def _bump_req_spec(spec: str, fix: str) -> str:
    if spec.startswith("=="):
        return f"=={fix}"
    upper = re.search(r"<\s*([0-9][^,\s;]*)", spec)
    if upper and compare(fix, upper.group(1)) < 0:
        return f">={fix},<{upper.group(1)}"
    return f">={fix}"


def bump_manifests(root: Path, ecosystem: str, package: str, fix: str) -> list[dict]:
    changes = []
    want = normalize_name(package, ecosystem)
    for dep in repo_tools.parse_manifests(root):
        if dep.ecosystem != ecosystem or normalize_name(dep.name, ecosystem) != want:
            continue
        if dep.version and compare(dep.version, fix, ecosystem) >= 0:
            continue
        p = root / dep.file
        text = p.read_text()
        if ecosystem == "npm" and p.name == "package.json":
            data = json.loads(text)
            for section in ("dependencies", "devDependencies"):
                if dep.name in (data.get(section) or {}):
                    old = data[section][dep.name]
                    prefix = old[0] if old[:1] in "^~" else ""
                    data[section][dep.name] = f"{prefix}{fix}"
                    changes.append({"file": dep.file, "from": old, "to": f"{prefix}{fix}"})
            indent = 2 if '\n  "' in text else 4
            p.write_text(json.dumps(data, indent=indent) + ("\n" if text.endswith("\n") else ""))
        elif p.name.endswith(".txt"):
            lines = text.splitlines(keepends=True)
            i = (dep.line or 1) - 1
            new_spec = _bump_req_spec(dep.spec, fix)
            original = lines[i]
            if dep.spec:
                lines[i] = original.replace(dep.spec, new_spec, 1)
            else:
                lines[i] = re.sub(rf"^(\s*{re.escape(dep.name)}(\[[^\]]*\])?)", rf"\g<1>{new_spec}", original, count=1)
            p.write_text("".join(lines))
            changes.append({"file": dep.file, "from": dep.spec or "(unpinned)", "to": new_spec})
        elif p.name == "pyproject.toml":
            new_spec = _bump_req_spec(dep.spec, fix)
            pat = re.compile(rf'(["\']){re.escape(dep.name)}(\[[^\]]*\])?\s*{re.escape(dep.spec)}')
            text2, n = pat.subn(lambda m: f"{m.group(1)}{dep.name}{m.group(2) or ''}{new_spec}", text, count=1)
            if n:
                p.write_text(text2)
                changes.append({"file": dep.file, "from": dep.spec or "(unpinned)", "to": new_spec})
    return changes


# ------------------------------------------------------------------ deterministic code hardening

KNOWN_HARDENING = {
    "pyyaml": [
        (re.compile(r"yaml\.load\(([^()]*?),\s*Loader\s*=\s*yaml\.(?:Full|Unsafe)?Loader\s*\)"), r"yaml.safe_load(\1)"),
        (re.compile(r"yaml\.full_load\("), "yaml.safe_load("),
        (re.compile(r"yaml\.full_load_all\("), "yaml.safe_load_all("),
    ],
}


def apply_hardening(root: Path, package: str, vulnerable_files: list[str]) -> list[dict]:
    rules = KNOWN_HARDENING.get(normalize_name(package, "PyPI"), [])
    edits = []
    for rel in sorted(set(vulnerable_files)):
        p = root / rel
        src = p.read_text()
        new = src
        for pat, rep in rules:
            new = pat.sub(rep, new)
        if new != src:
            p.write_text(new)
            edits.append({"file": rel, "kind": "hardening", "rule": "replace unsafe loader with safe_load"})
    return edits


def apply_llm_edits(root: Path, edits: list[Edit]) -> tuple[list[dict], list[str]]:
    applied, skipped = [], []
    for e in edits:
        p = (root / e.file).resolve()
        if not str(p).startswith(str(root.resolve())) or not p.exists():
            skipped.append(f"{e.file}: file not found")
            continue
        src = p.read_text()
        if src.count(e.search) != 1:
            skipped.append(f"{e.file}: search text matched {src.count(e.search)} times")
            continue
        p.write_text(src.replace(e.search, e.replace, 1))
        applied.append({"file": e.file, "kind": "llm"})
    return applied, skipped


# ------------------------------------------------------------------ regression tests

def default_test(state: InvestigationState, fix: str) -> tuple[str, str]:
    pkg, eco = state["package"], state["ecosystem"]
    adv = (state.get("advisory_ids") or ["advisory"])[0]
    slug = re.sub(r"[^a-z0-9]+", "_", f"{pkg}_{adv}".lower()).strip("_")
    probe = PROBES / f"{adv}.py"
    if eco == "npm":
        path = f"test/security/{slug}.test.js"
        body = (f"// Security regression test generated by Patchwise for {adv}\n"
                f"const assert = require('assert');\nconst v = require('{pkg}/package.json').version;\n"
                f"const cmp = (a,b)=>{{const x=a.split('.').map(Number),y=b.split('.').map(Number);"
                f"for(let i=0;i<3;i++){{if((x[i]||0)!==(y[i]||0))return (x[i]||0)-(y[i]||0);}}return 0;}};\n"
                f"assert.ok(cmp(v,'{fix}')>=0, `{pkg} ${{v}} is vulnerable to {adv}; need >= {fix}`);\n")
        return path, body
    path = f"tests/security/test_{slug}.py"
    header = (f'"""Security regression test generated by Patchwise for {adv}.\n\n'
              f'Fails while {pkg} is in the advisory\'s affected range; passes once fixed (>= {fix})."""\n'
              "import re\nfrom importlib.metadata import version\n\n\n"
              "def _v(s):\n    return tuple(int(x) for x in re.findall(r\"\\d+\", s)[:3])\n\n\n"
              f"def test_{slug}_patched_version():\n"
              f"    installed = version(\"{pkg}\")\n"
              f"    assert _v(installed) >= _v(\"{fix}\"), f\"{pkg} {{installed}} is affected by {adv}\"\n")
    if probe.exists():
        header += "\n\n" + probe.read_text()
    return path, header


def _reset(root: Path) -> None:
    repo_tools.run_git(["reset", "-q", "--hard", "HEAD"], cwd=root)
    repo_tools.run_git(["clean", "-q", "-fd", "-e", ".pwvenv", "-e", "node_modules"], cwd=root)


def diff(root: Path) -> str:
    repo_tools.run_git(["add", "-A", "-N", "."], cwd=root)  # .pwvenv/node_modules are in info/exclude
    return repo_tools.run_git(["diff", "--", ".", ":!.pwvenv", ":!node_modules"], cwd=root)


def remediation(state: InvestigationState) -> InvestigationState:
    inv = state["investigation_id"]
    root = Path(state["workdir"])
    attempt = state.get("attempts", 0) + 1
    candidates = state["research"].get("candidates") or [state["research"]["fix_version"]]
    fix = candidates[min(attempt - 1, len(candidates) - 1)]
    exclude = root / ".git" / "info" / "exclude"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    if ".pwvenv" not in (exclude.read_text() if exclude.exists() else ""):
        with exclude.open("a") as f:
            f.write("\n.pwvenv/\nnode_modules/\n")
    _reset(root)
    why = "minimal safe version" if attempt == 1 else "escalating after failed validation"
    emit(inv, AGENT, f"Attempt {attempt}: upgrading {state['package']} {state.get('current_version')} → {fix} ({why})")

    bumps = bump_manifests(root, state["ecosystem"], state["package"], fix)
    vuln_files = [c["file"] for c in state["code"]["vulnerable_calls"]]
    feedback = (state.get("validation") or {}).get("feedback")
    # keep hardening edits unless the previous attempt broke the project's own tests
    harden = not (feedback and "run test suite" in feedback)
    edits = apply_hardening(root, state["package"], vuln_files) if harden else []

    plan = None
    if state["code"]["vulnerable_calls"] or feedback:
        files = {}
        for rel in sorted(set(vuln_files))[:4]:
            files[rel] = (root / rel).read_text()[:12000]
        plan = structured(
            "You are a senior engineer fixing a dependency vulnerability. Make the smallest safe change. The manifest "
            "version bump is already applied. Edits must use exact search strings from the files shown. The test must "
            "run offline, fail on the vulnerable version and pass on the fixed version.",
            f"Package {state['package']} ({state['ecosystem']}) upgraded {state.get('current_version')} → {fix}\n"
            f"Advisory: {state['research']['insight']}\nUpgrade notes: {state['research']['insight'].get('upgrade_notes')}\n"
            f"Vulnerable call sites: {[(c['file'], c['line'], c['code']) for c in state['code']['vulnerable_calls'][:10]]}\n"
            f"Previous validation feedback: {feedback or 'n/a'}\n\nFiles:\n" +
            "\n\n".join(f"=== {k} ===\n{v}" for k, v in files.items()),
            RemediationPlan)
    skipped: list[str] = []
    if plan:
        llm_applied, skipped = apply_llm_edits(root, plan.edits)
        edits += llm_applied
        test_path, test_body = plan.test_file_path, plan.test_file_content
        explanation = plan.explanation
    else:
        test_path, test_body = default_test(state, fix)
        explanation = (f"Upgrade {state['package']} to {fix}, the minimal version outside every advisory's affected "
                       f"range" + (", and replace unsafe call sites with safe equivalents" if edits else "") + ".")
    tp = (root / test_path).resolve()
    if str(tp).startswith(str(root.resolve())):
        tp.parent.mkdir(parents=True, exist_ok=True)
        tp.write_text(test_body)

    patch = diff(root)
    result = {"attempt": attempt, "fix_version": fix, "manifest_changes": bumps, "code_edits": edits,
              "skipped_edits": skipped, "test_file": test_path, "explanation": explanation, "diff": patch,
              "llm": plan is not None}
    emit(inv, AGENT, f"Prepared patch: {len(bumps)} manifest change(s), {len(edits)} code edit(s), test {test_path}",
         {k: v for k, v in result.items() if k != "diff"})
    update(inv, patch=patch, report_patch={"remediation": result})
    return {"remediation": result, "attempts": attempt}

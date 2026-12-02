"""Repository access + static analysis: manifests, import/call sites, reachability."""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import tomllib
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ..config import get_settings

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", ".pwvenv", "__pycache__", "dist", "build", ".tox",
             "site-packages", ".mypy_cache", ".pytest_cache"}

# PyPI distribution name -> import name(s) where they differ
PY_IMPORT_NAMES = {
    "pyyaml": ["yaml"], "pillow": ["PIL"], "beautifulsoup4": ["bs4"], "scikit-learn": ["sklearn"],
    "python-dateutil": ["dateutil"], "pyjwt": ["jwt"], "opencv-python": ["cv2"], "protobuf": ["google.protobuf"],
    "pycryptodome": ["Crypto"], "python-jose": ["jose"], "msgpack-python": ["msgpack"], "pymongo": ["pymongo", "bson"],
    "jinja2": ["jinja2"], "markupsafe": ["markupsafe"], "werkzeug": ["werkzeug"], "psycopg2-binary": ["psycopg2"],
}


def run_git(args: list[str], cwd: Path | None = None, timeout: int = 300) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    r = subprocess.run(["git", "-c", "safe.directory=*", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(a if 'x-access-token' not in a else '<url>' for a in args)} failed: "
                           f"{r.stderr.strip()[:500]}")
    return r.stdout


def clone(repo_url: str, ref: str | None = None, token: str | None = None, dest: Path | None = None) -> Path:
    dest = dest or get_settings().workspace_dir / f"repo-{uuid.uuid4().hex[:10]}"
    url = repo_url
    if token and url.startswith("https://github.com/"):
        url = url.replace("https://", f"https://x-access-token:{token}@", 1)
    if Path(repo_url).exists():  # local path (tests / self-hosted mirrors)
        url = str(Path(repo_url).resolve())
    args = ["clone", "--quiet", "--depth", "50"]
    if ref:
        args += ["--branch", ref]
    run_git([*args, url, str(dest)])
    run_git(["remote", "set-url", "origin", repo_url], cwd=dest)  # never persist the token
    return dest


def cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def iter_files(root: Path, suffixes: tuple[str, ...]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            if f.endswith(suffixes):
                yield Path(dirpath) / f


# ------------------------------------------------------------------ manifests

@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: str | None      # resolved/pinned version, None if unpinned
    spec: str                # raw specifier
    file: str                # path relative to repo root
    line: int | None = None
    dev: bool = False


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*([<>=!~].*?)?\s*(?:;.*)?(?:#.*)?$")


def _pinned(spec: str | None) -> str | None:
    if not spec:
        return None
    m = re.match(r"^\s*===?\s*([0-9][^\s,;]*)\s*$", spec)
    return m.group(1) if m else None


def parse_manifests(root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    for p in iter_files(root, (".txt", ".toml", ".json")):
        rel = str(p.relative_to(root))
        name = p.name
        if name.endswith(".txt") and "requirements" in name.lower():
            for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
                if not line.strip() or line.strip().startswith(("#", "-")):
                    continue
                m = _REQ.match(line)
                if m:
                    spec = (m.group(3) or "").strip()
                    deps.append(Dependency("PyPI", m.group(1), _pinned(spec), spec, rel, i,
                                           dev="dev" in name.lower() or "test" in name.lower()))
        elif name == "pyproject.toml":
            try:
                data = tomllib.loads(p.read_text())
            except Exception:
                continue
            for raw in data.get("project", {}).get("dependencies", []):
                m = _REQ.match(raw)
                if m:
                    spec = (m.group(3) or "").strip()
                    deps.append(Dependency("PyPI", m.group(1), _pinned(spec), spec, rel))
        elif name == "package.json":
            try:
                data = json.loads(p.read_text())
            except Exception:
                continue
            lock = p.with_name("package-lock.json")
            resolved = _npm_lock_versions(lock) if lock.exists() else {}
            for section, dev in (("dependencies", False), ("devDependencies", True)):
                for n, spec in (data.get(section) or {}).items():
                    ver = resolved.get(n) or (re.sub(r"^[\^~=v]", "", spec) if re.match(r"^[\^~=v]?\d+\.\d+\.\d+$", spec) else None)
                    deps.append(Dependency("npm", n, ver, spec, rel, _line_of(p, f'"{n}"'), dev))
    return deps


def _npm_lock_versions(lock: Path) -> dict[str, str]:
    try:
        data = json.loads(lock.read_text())
    except Exception:
        return {}
    out = {}
    for key, meta in (data.get("packages") or {}).items():
        if key.startswith("node_modules/") and key.count("node_modules/") == 1:
            out[key[len("node_modules/"):]] = meta.get("version")
    for n, meta in (data.get("dependencies") or {}).items():  # lockfile v1
        out.setdefault(n, meta.get("version"))
    return out


def _line_of(p: Path, needle: str) -> int | None:
    for i, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
        if needle in line:
            return i
    return None


# ------------------------------------------------------------------ usages + reachability

@dataclass
class Usage:
    file: str
    line: int
    kind: str           # import | call
    symbol: str
    code: str
    function: str | None = None
    vulnerable: bool = False


@dataclass
class CodeAnalysis:
    files_scanned: int = 0
    imports: list[Usage] = field(default_factory=list)
    calls: list[Usage] = field(default_factory=list)
    vulnerable_calls: list[Usage] = field(default_factory=list)
    reachable_paths: list[list[str]] = field(default_factory=list)   # entrypoint -> ... -> vulnerable fn
    entrypoints: list[str] = field(default_factory=list)
    test_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"files_scanned": self.files_scanned,
                "imports": [asdict(u) for u in self.imports[:50]],
                "calls": [asdict(u) for u in self.calls[:100]],
                "vulnerable_calls": [asdict(u) for u in self.vulnerable_calls[:50]],
                "reachable_paths": self.reachable_paths[:20],
                "entrypoints": self.entrypoints[:50],
                "test_files": self.test_files[:50]}


ENTRY_DECORATORS = re.compile(r"(route|get|post|put|patch|delete|websocket|command|task|handler|api_view|on_event)",
                              re.I)


def import_names(package: str, ecosystem: str) -> list[str]:
    if ecosystem == "npm":
        return [package]
    key = re.sub(r"[-_.]+", "-", package).lower()
    return PY_IMPORT_NAMES.get(key, [key.replace("-", "_")])


def analyze_python(root: Path, package: str, symbols: list[str]) -> CodeAnalysis:
    mods = import_names(package, "PyPI")
    syms = set(symbols)
    res = CodeAnalysis()
    func_calls: dict[str, set[str]] = {}     # qualified fn -> called simple names
    fn_by_name: dict[str, set[str]] = {}     # simple name -> qualified fns
    vuln_fns: set[str] = set()
    entry: set[str] = set()

    for path in iter_files(root, (".py",)):
        rel = str(path.relative_to(root))
        res.files_scanned += 1
        if re.search(r"(^|/)(tests?/|test_[^/]*\.py$|[^/]*_test\.py$)", rel):
            res.test_files.append(rel)
        src = path.read_text(errors="ignore")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        lines = src.splitlines()
        aliases: dict[str, str] = {}     # local name -> fully qualified symbol within package
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if any(a.name == m or a.name.startswith(m + ".") for m in mods):
                        aliases[a.asname or a.name.split(".")[0]] = a.name
                        res.imports.append(Usage(rel, node.lineno, "import", a.name, lines[node.lineno - 1].strip()))
            elif isinstance(node, ast.ImportFrom) and node.module:
                if any(node.module == m or node.module.startswith(m + ".") for m in mods):
                    for a in node.names:
                        aliases[a.asname or a.name] = f"{node.module}.{a.name}"
                        res.imports.append(Usage(rel, node.lineno, "import", f"{node.module}.{a.name}",
                                                 lines[node.lineno - 1].strip(), vulnerable=a.name in syms))
        modname = rel[:-3].replace("/", ".")

        class V(ast.NodeVisitor):
            def __init__(self):
                self.stack: list[str] = []

            def _fn(self, node):
                q = f"{modname}:{'.'.join(self.stack + [node.name])}"
                fn_by_name.setdefault(node.name, set()).add(q)
                func_calls.setdefault(q, set())
                for d in node.decorator_list:
                    if ENTRY_DECORATORS.search(ast.unparse(d)):
                        entry.add(q)
                if node.name == "main":
                    entry.add(q)
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            visit_FunctionDef = visit_AsyncFunctionDef = _fn

            def visit_ClassDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                cur = f"{modname}:{'.'.join(self.stack)}" if self.stack else f"{modname}:<module>"
                name = _call_name(node.func)
                if name:
                    func_calls.setdefault(cur, set()).add(name.split(".")[-1])
                    head = name.split(".")[0]
                    if head in aliases:
                        full = aliases[head] + name[len(head):]
                        leaf = full.split(".")[-1]
                        kw = [ast.unparse(k.value) for k in node.keywords]
                        argtxt = " ".join(kw + [ast.unparse(a) for a in node.args])
                        vulnerable = leaf in syms or any(s in argtxt for s in syms if len(s) > 4)
                        if vulnerable and re.search(r"\bSafe\w*Loader\b", argtxt):
                            vulnerable = False   # explicit safe loader neutralises loader-type advisories
                        u = Usage(rel, node.lineno, "call", full, lines[node.lineno - 1].strip(),
                                  function=cur, vulnerable=vulnerable)
                        res.calls.append(u)
                        if vulnerable:
                            res.vulnerable_calls.append(u)
                            vuln_fns.add(cur)
                self.generic_visit(node)

        V().visit(tree)
        if "__main__" in src:
            entry.add(f"{modname}:<module>")

    res.entrypoints = sorted(entry)
    # reverse call graph BFS: who (transitively) calls a function containing a vulnerable call?
    callers: dict[str, set[str]] = {}
    for caller, names in func_calls.items():
        for n in names:
            for callee in fn_by_name.get(n, ()):
                callers.setdefault(callee, set()).add(caller)
    for target in sorted(vuln_fns):
        frontier = [[target]]
        seen = {target}
        for _ in range(6):
            nxt = []
            for path in frontier:
                head = path[0]
                if head in entry:
                    res.reachable_paths.append(path)
                    continue
                for c in sorted(callers.get(head, ())):
                    if c not in seen and not _is_test(c):
                        seen.add(c)
                        nxt.append([c] + path)
            frontier = nxt
            if not frontier:
                break
    return res


def _is_test(q: str) -> bool:
    return bool(re.search(r"(^|\.)tests?(\.|:)|(^|\.)test_", q))


def _call_name(f: ast.AST) -> str | None:
    parts = []
    while isinstance(f, ast.Attribute):
        parts.append(f.attr)
        f = f.value
    if isinstance(f, ast.Name):
        parts.append(f.id)
        return ".".join(reversed(parts))
    return None


_JS_IMPORT = re.compile(r"""(?:const|let|var|import)\s+(?:\{([^}]*)\}|(\*\s+as\s+)?([A-Za-z_$][\w$]*))\s*(?:=\s*require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"])""")


def analyze_js(root: Path, package: str, symbols: list[str]) -> CodeAnalysis:
    res = CodeAnalysis()
    syms = set(symbols)
    for path in iter_files(root, (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        rel = str(path.relative_to(root))
        res.files_scanned += 1
        if re.search(r"(\.test\.|\.spec\.|__tests__/)", rel):
            res.test_files.append(rel)
        src = path.read_text(errors="ignore")
        lines = src.splitlines()
        local: list[str] = []
        for m in _JS_IMPORT.finditer(src):
            mod = m.group(4) or m.group(5)
            if mod != package and not mod.startswith(package + "/"):
                continue
            ln = src[:m.start()].count("\n") + 1
            if m.group(1):
                for n in m.group(1).split(","):
                    n = n.strip().split(" as ")[-1].strip()
                    if n:
                        local.append(n)
                        res.imports.append(Usage(rel, ln, "import", f"{package}.{n}", lines[ln - 1].strip(),
                                                 vulnerable=n in syms))
            else:
                local.append(m.group(3))
                res.imports.append(Usage(rel, ln, "import", package, lines[ln - 1].strip()))
        for alias in local:
            for cm in re.finditer(rf"\b{re.escape(alias)}(?:\.([A-Za-z_$][\w$]*))?\s*\(", src):
                ln = src[:cm.start()].count("\n") + 1
                leaf = cm.group(1) or alias
                u = Usage(rel, ln, "call", f"{package}.{leaf}", lines[ln - 1].strip(), vulnerable=leaf in syms)
                res.calls.append(u)
                if u.vulnerable:
                    res.vulnerable_calls.append(u)
    return res


def analyze(root: Path, ecosystem: str, package: str, symbols: list[str]) -> CodeAnalysis:
    return analyze_js(root, package, symbols) if ecosystem == "npm" else analyze_python(root, package, symbols)


def snippet(root: Path, rel: str, line: int, ctx: int = 6) -> str:
    lines = (root / rel).read_text(errors="ignore").splitlines()
    lo, hi = max(0, line - 1 - ctx), min(len(lines), line + ctx)
    return "\n".join(f"{i + 1:>4} {lines[i]}" for i in range(lo, hi))

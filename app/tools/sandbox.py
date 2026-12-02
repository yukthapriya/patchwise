"""Isolated code execution for the Validation Agent.

Docker mode (default): every command runs in a throw-away container with dropped
capabilities, no-new-privileges, CPU/memory/PID limits, and the repository mounted
at /work. Dependency installation may use the network; the test phase runs with
`--network none` so code under test cannot exfiltrate anything.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ..config import get_settings

CA_IN_CONTAINER = "/etc/ssl/certs/patchwise-extra-ca.crt"


@dataclass
class ExecResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float
    network: str

    def ok(self) -> bool:
        return self.exit_code == 0

    def to_dict(self):
        d = asdict(self)
        d["stdout"] = d["stdout"][-6000:]
        d["stderr"] = d["stderr"][-4000:]
        return d


def _docker_cmd(workdir: Path, command: str, network: str) -> list[str]:
    s = get_settings()
    cmd = ["docker", "run", "--rm", "--network", network, "--user", f"{s.sandbox_uid}:{s.sandbox_uid}",
           "--memory", s.sandbox_memory, "--cpus", s.sandbox_cpus, "--pids-limit", "512",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "--tmpfs", "/tmp:rw,size=512m", "-e", "HOME=/tmp", "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1",
           "-e", "PYTHONDONTWRITEBYTECODE=1",
           "-v", f"{workdir.resolve()}:/work", "-w", "/work"]
    if network != "none" and s.sandbox_pass_proxy:
        for k in ("HTTPS_PROXY", "https_proxy", "NO_PROXY"):
            if os.environ.get(k):
                cmd += ["-e", f"{k}={os.environ[k]}"]
        ca = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
        if ca and Path(ca).exists():
            cmd += ["-v", f"{ca}:{CA_IN_CONTAINER}:ro", "-e", f"PIP_CERT={CA_IN_CONTAINER}",
                    "-e", f"SSL_CERT_FILE={CA_IN_CONTAINER}", "-e", f"NODE_EXTRA_CA_CERTS={CA_IN_CONTAINER}"]
    return cmd + [s.sandbox_image, "sh", "-c", command]


def _own(workdir: Path, uid: int) -> None:
    """Hand the checkout to the unprivileged sandbox user (the API itself runs as root in its container)."""
    if os.geteuid() != 0:
        return
    for dirpath, dirnames, filenames in os.walk(workdir):
        for name in [dirpath, *(os.path.join(dirpath, f) for f in filenames)]:
            try:
                if os.lstat(name).st_uid != uid:
                    os.lchown(name, uid, uid)
            except FileNotFoundError:
                pass


def run(workdir: Path, command: str, network: str = "none", timeout: int | None = None) -> ExecResult:
    s = get_settings()
    timeout = timeout or s.sandbox_timeout
    t0 = time.time()
    if s.sandbox_mode == "docker":
        _own(workdir, s.sandbox_uid)
        argv = _docker_cmd(workdir, command, network)
        cwd = None
    else:  # local mode: development only — no isolation
        argv = ["sh", "-c", command]
        cwd = workdir
    try:
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        code, out, err = r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        code, out, err = 124, (e.stdout or b"").decode(errors="ignore") if isinstance(e.stdout, bytes) else (e.stdout or ""), f"timeout after {timeout}s"
    return ExecResult(command, code, out, err, round(time.time() - t0, 2), network if s.sandbox_mode == "docker" else "host")


def python_validation_plan(dep_file: str, package: str, has_tests: bool) -> list[tuple[str, str, str]]:
    """(label, command, network) steps for a Python repository."""
    install = s_install = get_settings().sandbox_install_network
    q = shlex.quote
    steps = [("create venv", "python -m venv .pwvenv", "none")]
    if dep_file.endswith(".txt"):
        steps.append(("install dependencies", f".pwvenv/bin/pip install -q -r {q(dep_file)} pytest", install))
    else:
        steps.append(("install project", ".pwvenv/bin/pip install -q -e . pytest", s_install))
    steps.append(("verify installed version", f".pwvenv/bin/pip show {q(package)}", "none"))
    if has_tests:
        steps.append(("run test suite (offline)", ".pwvenv/bin/python -m pytest -q -p no:cacheprovider", "none"))
    return steps


def npm_validation_plan(package: str, has_tests: bool, has_lock: bool) -> list[tuple[str, str, str]]:
    install = get_settings().sandbox_install_network
    steps = [("install dependencies",
              ("npm ci" if has_lock else "npm install") + " --ignore-scripts --no-audit --no-fund", install),
             ("verify installed version", f"npm ls {shlex.quote(package)} --depth=0", "none")]
    if has_tests:
        steps.append(("run test suite (offline)", "npm test --silent", "none"))
    return steps

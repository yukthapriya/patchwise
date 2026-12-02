"""GitHub integration: App auth, webhook verification, Dependabot alerts, branches and PRs."""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from pathlib import Path
from typing import Any

import httpx
import jwt

from ..config import get_settings
from .repo import run_git

_token_cache: dict[int, tuple[str, float]] = {}


def verify_signature(body: bytes, signature: str | None, secret: str | None) -> bool:
    if not secret:
        return False
    if not signature or not signature.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def parse_repo(repo_or_url: str) -> str | None:
    """'https://github.com/o/r(.git)' or 'o/r' -> 'o/r'; None for non-GitHub (e.g. local paths)."""
    m = re.match(r"^(?:https://github\.com/)?([\w.\-]+)/([\w.\-]+?)(?:\.git)?/?$", repo_or_url.strip())
    if not m or Path(repo_or_url).exists():
        return None
    return f"{m.group(1)}/{m.group(2)}"


def _app_jwt() -> str:
    s = get_settings()
    now = int(time.time())
    key = (s.github_app_private_key or "").replace("\\n", "\n")
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, key, algorithm="RS256")


def _api(token: str | None, bearer_jwt: str | None = None) -> httpx.Client:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "patchwise"}
    if bearer_jwt:
        h["Authorization"] = f"Bearer {bearer_jwt}"
    elif token:
        h["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=get_settings().github_api, headers=h, timeout=30)


def installation_token(installation_id: int) -> str:
    cached = _token_cache.get(installation_id)
    if cached and cached[1] > time.time() + 120:
        return cached[0]
    with _api(None, _app_jwt()) as c:
        r = c.post(f"/app/installations/{installation_id}/access_tokens")
        r.raise_for_status()
        tok = r.json()["token"]
    _token_cache[installation_id] = (tok, time.time() + 3300)
    return tok


def token_for(installation_id: int | None) -> str | None:
    s = get_settings()
    if installation_id and s.github_app_id and s.github_app_private_key:
        return installation_token(installation_id)
    return s.github_token


def default_branch(repo: str, token: str | None) -> str:
    with _api(token) as c:
        r = c.get(f"/repos/{repo}")
        r.raise_for_status()
        return r.json()["default_branch"]


def dependabot_alerts(repo: str, token: str | None, state: str = "open") -> list[dict[str, Any]]:
    with _api(token) as c:
        r = c.get(f"/repos/{repo}/dependabot/alerts", params={"state": state, "per_page": 100})
        r.raise_for_status()
        return r.json()


def commit_and_push(workdir: Path, branch: str, message: str, repo: str | None, token: str | None) -> str:
    s = get_settings()
    run_git(["checkout", "-B", branch], cwd=workdir)
    run_git(["add", "-A", "."], cwd=workdir)  # sandbox artefacts are excluded via .git/info/exclude
    run_git(["-c", f"user.name={s.git_author_name}", "-c", f"user.email={s.git_author_email}",
             "commit", "-q", "-m", message], cwd=workdir)
    sha = run_git(["rev-parse", "HEAD"], cwd=workdir).strip()
    if repo and token:
        url = f"https://x-access-token:{token}@github.com/{repo}.git"
        run_git(["push", "--force", url, f"HEAD:refs/heads/{branch}"], cwd=workdir)
    return sha


def open_pull_request(repo: str, token: str, head: str, base: str, title: str, body: str,
                      labels: list[str] | None = None) -> str:
    with _api(token) as c:
        r = c.post(f"/repos/{repo}/pulls", json={"title": title, "head": head, "base": base, "body": body,
                                                 "maintainer_can_modify": True})
        if r.status_code == 422 and "already exists" in r.text:
            ex = c.get(f"/repos/{repo}/pulls", params={"head": f"{repo.split('/')[0]}:{head}", "state": "open"})
            ex.raise_for_status()
            return ex.json()[0]["html_url"]
        r.raise_for_status()
        pr = r.json()
        if labels:
            c.post(f"/repos/{repo}/issues/{pr['number']}/labels", json={"labels": labels})
        return pr["html_url"]

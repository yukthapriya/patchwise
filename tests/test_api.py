"""API + GitHub integration tests (GitHub HTTP is mocked)."""
import hashlib
import hmac
import json
import os

import httpx
import pytest

from app.tools import github


def test_open_pull_request_and_labels(monkeypatch):
    seen = []

    def handler(req: httpx.Request):
        seen.append((req.method, req.url.path, json.loads(req.content or b"{}")))
        if req.url.path.endswith("/pulls"):
            return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/acme/api/pull/7"})
        return httpx.Response(200, json=[])

    monkeypatch.setattr(github, "_api", lambda token, jwt_=None: httpx.Client(
        base_url="https://api.github.com", transport=httpx.MockTransport(handler)))
    url = github.open_pull_request("acme/api", "tok", "patchwise/x", "main", "t", "b", labels=["security"])
    assert url.endswith("/pull/7")
    assert seen[0][2]["head"] == "patchwise/x" and seen[0][2]["base"] == "main"
    assert seen[1][1] == "/repos/acme/api/issues/7/labels"


@pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="needs Postgres")
def test_webhook_and_auth(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec")
    monkeypatch.setenv("ADMIN_TOKEN", "t0k")
    from app.config import get_settings
    get_settings.cache_clear()
    from fastapi.testclient import TestClient
    from app import main, service

    queued = []
    monkeypatch.setattr(service, "create_investigation", lambda *a, **k: queued.append(a) or ({}, True))
    monkeypatch.setattr(service, "recover", lambda: None)
    with TestClient(main.app) as c:
        assert c.get("/api/investigations").status_code == 401
        assert c.get("/api/investigations", headers={"Authorization": "Bearer t0k"}).status_code == 200
        payload = {"action": "created", "installation": {"id": 42},
                   "repository": {"clone_url": "https://github.com/acme/api.git", "full_name": "acme/api"},
                   "alert": {"dependency": {"package": {"ecosystem": "pip", "name": "pyyaml"}},
                             "security_advisory": {"ghsa_id": "GHSA-8q59-q68h-6hv4"}}}
        body = json.dumps(payload).encode()
        sig = "sha256=" + hmac.new(b"whsec", body, hashlib.sha256).hexdigest()
        bad = c.post("/api/webhooks/github", content=body, headers={"X-GitHub-Event": "dependabot_alert",
                                                                    "X-Hub-Signature-256": "sha256=00"})
        assert bad.status_code == 401
        ok = c.post("/api/webhooks/github", content=body, headers={"X-GitHub-Event": "dependabot_alert",
                                                                   "X-Hub-Signature-256": sig})
        assert ok.json() == {"queued": "pyyaml"}
    assert queued[0][:2] == ("https://github.com/acme/api", "pyyaml") and queued[0][4] == ["GHSA-8q59-q68h-6hv4"]
    assert queued[0][6] == 42

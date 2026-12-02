"""Fast unit tests — no database, network or Docker required."""
import json
import subprocess
from pathlib import Path

import pytest

from app.tools import cvss, github, repo, versions
from app.agents import remediation, risk

FIXTURE_REPO = Path(__file__).parent / "fixtures" / "vulnerable_app"


def test_cvss_scores_match_nvd():
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss.base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N") == 6.1
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H") == 7.2
    assert cvss.base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert cvss.severity_label(9.8) == "critical"


AFFECTED = [{"package": {"ecosystem": "PyPI", "name": "PyYAML"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]


@pytest.mark.parametrize("v,expected", [("5.3.1", True), ("5.4", False), ("6.0.1", False), ("3.13", True)])
def test_osv_ranges(v, expected):
    assert versions.is_affected(v, AFFECTED, "pyyaml", "PyPI") is expected


def test_multi_interval_and_npm():
    aff = [{"package": {"ecosystem": "npm", "name": "x"}, "ranges": [{"type": "SEMVER", "events": [
        {"introduced": "1.0.0"}, {"fixed": "1.2.3"}, {"introduced": "2.0.0"}, {"fixed": "2.0.5"}]}]}]
    assert versions.is_affected("1.2.0", aff, "x", "npm")
    assert not versions.is_affected("1.5.0", aff, "x", "npm")
    assert versions.is_affected("2.0.4", aff, "x", "npm")
    assert versions.compare("1.0.0-beta.2", "1.0.0", "npm") == -1
    assert versions.choose_fix_version("2.0.1", [{"affected": aff}], "x", "npm") == "2.0.5"


def test_webhook_signature():
    body = b'{"a":1}'
    import hashlib, hmac
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert github.verify_signature(body, sig, "s3cret")
    assert not github.verify_signature(body, sig, "other")
    assert not github.verify_signature(body, None, "s3cret")
    assert github.parse_repo("https://github.com/acme/api.git") == "acme/api"


@pytest.fixture
def work(tmp_path):
    dst = tmp_path / "repo"
    subprocess.run(["cp", "-r", str(FIXTURE_REPO), str(dst)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=dst, check=True)
    subprocess.run(["git", "add", "-A"], cwd=dst, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "i"], cwd=dst, check=True)
    return dst


def test_manifest_parsing(work):
    deps = {(d.ecosystem, d.name): d for d in repo.parse_manifests(work)}
    assert deps[("PyPI", "pyyaml")].version == "5.3.1"
    assert deps[("PyPI", "requests")].version == "2.25.1"
    assert deps[("npm", "lodash")].version == "4.17.15"


def test_reachability_analysis(work):
    ca = repo.analyze_python(work, "pyyaml", ["full_load", "FullLoader", "load"])
    vuln = {(u.file, u.symbol) for u in ca.vulnerable_calls}
    assert ("svc/loader.py", "yaml.load") in vuln
    assert all(u.symbol != "yaml.safe_load" for u in ca.vulnerable_calls)       # safe API not flagged
    assert any(p[0].endswith(":upload") and p[-1].endswith(":parse") for p in ca.reachable_paths)


def test_js_analysis(work):
    ca = repo.analyze_js(work, "lodash", ["template"])
    assert [u.symbol for u in ca.vulnerable_calls] == ["lodash.template"]


def test_bump_and_harden(work):
    changes = remediation.bump_manifests(work, "PyPI", "pyyaml", "6.0.2")
    assert changes == [{"file": "requirements.txt", "from": "==5.3.1", "to": "==6.0.2"}]
    assert "pyyaml==6.0.2" in (work / "requirements.txt").read_text()
    remediation.bump_manifests(work, "npm", "lodash", "4.17.21")
    assert json.loads((work / "package.json").read_text())["dependencies"]["lodash"] == "^4.17.21"
    edits = remediation.apply_hardening(work, "pyyaml", ["svc/loader.py"])
    assert edits and "yaml.safe_load(text)" in (work / "svc/loader.py").read_text()


def test_risk_score_prefers_reachable():
    reach, _ = risk.score(9.8, True, True, 1, 1, False, True, None)
    imported, _ = risk.score(9.8, True, True, 0, 0, False, True, None)
    dev, _ = risk.score(9.8, True, True, 1, 1, True, True, None)
    assert reach == 98.0 and imported < reach and dev < imported
    assert risk.score(9.8, False, True, 1, 1, False, True, None) == (0.0, "not_affected")

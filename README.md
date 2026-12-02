<p align="center">
  <img src="docs/banner.svg" alt="Patchwise — from CVE alert to verified fix" width="100%">
</p>

<p align="center">
  <a href="#-quick-start"><img alt="Quick start" src="https://img.shields.io/badge/quick_start-3_commands-3ee6c4?style=for-the-badge&labelColor=0b0d11"></a>
  <a href="https://claude.ai/artifact/Wmvrt7VAsczQV16s5pSLrX"><img alt="Live demo" src="https://img.shields.io/badge/live_demo-open-3ee6c4?style=for-the-badge&labelColor=0b0d11"></a>
  <a href=".github/workflows/ci.yml"><img alt="CI" src="https://github.com/yukthapriya/patchwise/actions/workflows/ci.yml/badge.svg"></a>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.12-0b0d11?logo=python&logoColor=3ee6c4">
  <img alt="LangGraph" src="https://img.shields.io/badge/LangGraph-orchestration-0b0d11?logo=langchain&logoColor=3ee6c4">
  <img alt="OpenAI" src="https://img.shields.io/badge/OpenAI-Responses_API-0b0d11?logo=openai&logoColor=3ee6c4">
  <img alt="Postgres" src="https://img.shields.io/badge/Postgres-pgvector-0b0d11?logo=postgresql&logoColor=3ee6c4">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-sandboxed-0b0d11?logo=docker&logoColor=3ee6c4">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-API-0b0d11?logo=fastapi&logoColor=3ee6c4">
</p>

<br>

Engineering teams drown in Dependabot alerts and CVE notices. Most of them don't matter: the vulnerable function is never called, or no user input can reach it. The few that do matter take hours to triage, fix and verify.

**Patchwise does that work for you.** It reads the advisory, traces whether your code can actually reach the vulnerable call, scores the real risk, writes the fix and a regression test, and **proves the fix in an isolated sandbox**. Then it waits for a human to approve before opening a pull request.

<br>

## ✦ How it works

<p align="center">
  <img src="docs/pipeline.svg" alt="Patchwise agent pipeline" width="100%">
</p>

<table>
<tr>
<td width="50%" valign="top">

**🔎 Research Agent**<br>
Pulls advisories from OSV (GHSA, PyPA and npm, with CVE aliases), evaluates the exact affected ranges for your pinned version, and picks the minimal safe release that actually exists on PyPI or npm.

**🧭 Code Analysis Agent**<br>
Parses your code into an AST, finds every call to the vulnerable API, and walks the call graph back to HTTP routes, CLI commands and `main`. An optional LLM taint review judges whether attacker input can reach each call.

**⚖️ Risk Agent**<br>
A built-in CVSS v3.1 calculator combined with real evidence: is the version affected, is the package imported, is the vulnerable function called and reachable, is it dev-only? The result is a 0–100 score and a P0–P3 priority.

</td>
<td width="50%" valign="top">

**🛠 Remediation Agent**<br>
Bumps the manifest (keeping your pin style), rewrites unsafe call sites, and writes a security regression test. Where one exists, the test includes a **real exploit probe**.

**🧪 Validation Agent**<br>
Runs in a throw-away container: install the patched dependencies, run your whole test suite **offline**, then reinstall the vulnerable version and confirm the new test **fails** on it. If anything breaks, it feeds the error back and escalates to a newer version.

**✋ Human Approval → Pull Request**<br>
A durable LangGraph `interrupt()`. The run waits in Postgres, survives restarts, and resumes when you click approve. The PR body carries the full investigation.

</td>
</tr>
</table>

<br>

## ✦ See it work

<p align="center">
  <img src="docs/dashboard.png" alt="Patchwise dashboard showing a critical pyyaml investigation awaiting approval" width="100%">
</p>

This is a real run against a sample service that pins `pyyaml==5.3.1` (CVE-2020-14343, arbitrary code execution):

| | What Patchwise found |
|---|---|
| **Reachability** | `POST /config` → `parse_config()` → `yaml.load(..., Loader=FullLoader)` |
| **Risk** | **98/100 · P0**: a critical advisory, reachable from an HTTP route |
| **Self-correction** | `5.4` ✗ and `5.4.1` ✗ no longer build with modern tooling. Patchwise escalated to `6.0.4` ✓ on its own |
| **Proof** | The generated exploit probe **ran attacker code on 5.3.1** and is **blocked on 6.0.4**; the app's own tests stay green |
| **Not affected** | `lodash` isn't a dependency of this repo, so the investigation was closed automatically with no noise |

<table>
<tr>
<td width="33%"><img src="docs/code-paths.png" alt="Code paths: entrypoint to vulnerable call"><p align="center"><sub><b>Code paths</b>: entrypoint → vulnerable call</sub></p></td>
<td width="33%"><img src="docs/fix.png" alt="Fix: the proposed diff"><p align="center"><sub><b>Fix</b>: manifest bump, hardening and test</sub></p></td>
<td width="33%"><img src="docs/validation.png" alt="Validation: red/green proof"><p align="center"><sub><b>Validation</b>: red on vulnerable, green on fixed</sub></p></td>
</tr>
</table>

<br>

## ✦ Quick start

> **Prerequisites:** Docker Desktop, plus an OpenAI API key (optional: without one, every agent falls back to rule-based logic).

```bash
git clone https://github.com/yukthapriya/patchwise && cd patchwise
cp .env.example .env                 # set ADMIN_TOKEN (openssl rand -hex 32) and OPENAI_API_KEY
docker compose up -d --build         # API + Postgres/pgvector + sandbox image
```

Open **http://localhost:8000**, paste your `ADMIN_TOKEN`, click **Scan repository** and drop in any GitHub URL.

<details>
<summary><b>macOS note</b></summary>

Docker Desktop can't share `/var/lib`. Point the workspace at your home folder:

```bash
mkdir -p ~/patchwise-work && echo "PATCHWISE_WORK=$HOME/patchwise-work" >> .env
```
</details>

<details>
<summary><b>Local development</b></summary>

```bash
pip install -r requirements.txt -r requirements-dev.txt
docker build -t patchwise-sandbox sandbox
export DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/patchwise ADMIN_TOKEN=dev
uvicorn app.main:app --reload
pytest -q          # integration tests run automatically when DATABASE_URL is set
```
</details>

<details>
<summary><b>Deploy to Render</b></summary>

`render.yaml` is a ready-made Blueprint: a web service plus managed Postgres (pgvector is available). Render has no Docker daemon, so validation runs with `SANDBOX_MODE=local` inside the service container. For hard isolation of untrusted code, run `docker compose` on a VM instead.
</details>

<br>

## ✦ Connect GitHub

1. Create a GitHub App from [`github-app-manifest.json`](github-app-manifest.json). It needs Contents RW, Pull requests RW, Issues RW and Dependabot alerts R, and subscribes to the `dependabot_alert`, `push` and `installation_repositories` events.
2. Set the webhook URL to `https://<your-host>/api/webhooks/github` and copy the secret into `GITHUB_WEBHOOK_SECRET`.
3. Add `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY`, then install the App on your repos.

From then on, **installing the App scans the repo, and every new Dependabot alert opens an investigation**. For a quick start without an App, a fine-grained `GITHUB_TOKEN` with contents and pull-request write access works too.

<br>

## ✦ Security model

| | |
|---|---|
| 🧱 **Isolated execution** | Repository code runs only in throw-away containers, as uid 10001, with `--cap-drop ALL`, `no-new-privileges` and CPU, memory and PID limits |
| 🌐 **No network during tests** | Dependencies install first. Tests then run with `--network none`, so code under test can't phone home |
| ✋ **Human in the loop** | No branch is pushed without an explicit, audited approval |
| 🔑 **Short-lived credentials** | GitHub App installation tokens are cached in memory, never written to git remotes or checkpointed state |
| ✍️ **Verified webhooks** | HMAC-SHA256 signatures and constant-time token comparison |

<br>

## ✦ API

All endpoints except `/api/health` and the webhook require `Authorization: Bearer $ADMIN_TOKEN`. Interactive docs are at **`/docs`**.

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/scans` | Scan every pinned dependency and open investigations |
| `POST` | `/api/investigations` | Investigate one package (optionally pinned to specific advisories) |
| `GET` | `/api/investigations/{id}` | Full report with the agent timeline |
| `POST` | `/api/investigations/{id}/decision` | Approve or reject; resumes the paused graph |
| `GET` | `/api/investigations/{id}/patch` | Download the fix as a `.patch` |
| `POST` | `/api/investigations/{id}/retry` | Re-run a failed or rejected investigation |
| `POST` | `/api/webhooks/github` | GitHub App webhook receiver |

<br>

## ✦ Under the hood

```
app/
├── graph.py            LangGraph state machine + Postgres checkpointer + worker pool
├── agents/             orchestrator · research · code_analysis · risk · remediation · validation · approval
├── tools/              OSV advisories · CVSS 3.1 · version ranges · registry · AST analysis · sandbox · GitHub
├── memory.py           pgvector long-term memory (advisories, fixes, human decisions)
├── llm.py              OpenAI Responses API via LangChain, structured outputs
├── main.py             FastAPI: REST API, webhooks, dashboard
└── static/index.html   single-file dashboard
```

**Ecosystems:** PyPI (`requirements*.txt`, `pyproject.toml`) and npm (`package.json` + lockfile).
**Configuration:** see [`.env.example`](.env.example) and [`app/config.py`](app/config.py).

<br>

<p align="center">
  <sub>Built with LangGraph, LangChain, OpenAI, FastAPI, PostgreSQL + pgvector and Docker.</sub>
</p>

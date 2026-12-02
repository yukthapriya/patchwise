# Patchwise

**AI agents that investigate dependency vulnerabilities and propose verified fixes. Nothing reaches your repository until a human approves it.**

When a Dependabot alert or a new CVE lands, Patchwise does what a security engineer would do:

1. It works out which advisories apply to the exact version you pin.
2. It checks whether your code calls the vulnerable API, and whether an HTTP route or CLI entrypoint can reach that call.
3. It scores the risk in context, so it is not just the CVSS number.
4. It writes the smallest safe upgrade, hardens unsafe call sites and generates a security regression test.
5. It proves the fix in an isolated Docker sandbox. The patched install and the full offline test suite must pass, and the new test must **fail on the vulnerable version**.
6. It asks a human to approve, then opens a pull request with the full investigation write-up.

```
 GitHub App webhook ─┐                       ┌──────────────── LangGraph state machine (Postgres-checkpointed) ────────────────┐
 Dependabot alert    ├─► FastAPI ─► Runner ─►│ Orchestrator → Research → Code Analysis → Risk → Remediation ⇄ Validation    │
 push / install      │                       │                                                         │ (retry, escalate)  │
 dashboard / API  ───┘                       │                                    Human Approval (interrupt) → Create PR       │
                                             └──────────────────────────────────────────────────────────────────────────────────┘
        PostgreSQL + pgvector: investigations, audit events, LangGraph checkpoints, long-term agent memory
```

| Agent | What it does | Tools |
|---|---|---|
| **Orchestrator** | Clones the repo, finds the dependency in `requirements*.txt` / `pyproject.toml` / `package.json` + lockfile, plans the run, routes between agents | git, manifest parsers |
| **Research** | Pulls advisories from OSV (GHSA, PyPA and npm, with CVE aliases), evaluates affected ranges, picks the minimal safe version from the versions that actually exist on PyPI/npm, recalls similar past fixes from pgvector memory | OSV API, PyPI/npm registry, memory |
| **Code Analysis** | Finds imports and call sites with an AST, flags calls to vulnerable APIs, and builds a reverse call graph back to entrypoints (routes, CLI commands, `main`). Optionally runs an LLM taint review of each call site | Python `ast`, JS import/call scanner |
| **Risk** | Combines a built-in CVSS v3.1 calculator with evidence (affected? imported? vulnerable call? reachable? dev-only?) into a 0–100 contextual score and a P0–P3 priority | CVSS calculator, LLM judgement |
| **Remediation** | Bumps manifests (keeping your pin style), applies known hardening rules or LLM-proposed exact-match edits, and writes a regression test (version guard plus a real exploit probe where one exists) | git, rules, LLM |
| **Validation** | Runs in a sandbox: install (network allowed) → verify the installed version → full test suite (`--network none`) → red/green check against the vulnerable version. On failure it feeds the error back and **escalates** (minimal fix → latest in the same major → latest) | Docker sandbox |
| **Human Approval** | A LangGraph `interrupt()`. The run is paused durably in Postgres and survives restarts. Every decision is recorded in the audit log and in memory | dashboard / API |
| **Create PR** | Commits to `patchwise/<pkg>-<advisory>`, pushes, and opens a labelled PR with the full report. Without GitHub credentials it produces a downloadable `.patch` | GitHub App / token |

**LLM:** reasoning runs on the OpenAI Responses API through LangChain (`ChatOpenAI(use_responses_api=True)` with structured outputs). Every agent has a deterministic fallback, so the pipeline still works, with plainer prose, when `OPENAI_API_KEY` is unset or a call fails.

## What it caught in testing

This is a real run against `tests/fixtures`-style sample code (`pyyaml==5.3.1`, CVE-2020-14343):

* Risk scored **98/100 (P0)**: `yaml.load(..., Loader=FullLoader)` sits in `parse_config`, which the `POST /config` route reaches.
* Attempt 1 (`5.4`) and attempt 2 (`5.4.1`) **failed validation** because those sdists no longer build with modern Cython. Patchwise escalated to `6.0.4` on its own.
* The generated exploit probe **executed code on 5.3.1** and was blocked on 6.0.4. The project's own tests stayed green after `yaml.load` was rewritten to `yaml.safe_load`.

## Run it

### Docker Compose (recommended: full sandbox isolation)
```bash
cp .env.example .env            # set ADMIN_TOKEN, OPENAI_API_KEY, GitHub credentials
docker compose up -d --build
open http://localhost:8000      # paste ADMIN_TOKEN when prompted
```

### Local development
```bash
pip install -r requirements.txt -r requirements-dev.txt
docker build -t patchwise-sandbox sandbox
export DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/patchwise ADMIN_TOKEN=dev
uvicorn app.main:app --reload
pytest -q                       # unit tests; integration tests run when DATABASE_URL is set
```

### Render (one click, PaaS)
`render.yaml` creates the service and a managed Postgres (pgvector is available on Render Postgres). PaaS hosts have no Docker daemon, so validation runs with `SANDBOX_MODE=local` inside the service container. Use Compose on a VM when you need hard isolation for untrusted code.

## Connect GitHub
1. Create a GitHub App from `github-app-manifest.json` (or by hand). It needs these permissions: Contents RW, Pull requests RW, Issues RW, Dependabot alerts R. It subscribes to the `dependabot_alert`, `push` and `installation_repositories` events.
2. Set the webhook URL to `https://<host>/api/webhooks/github` and set `GITHUB_WEBHOOK_SECRET`.
3. Set `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY`, then install the app on your repos. Installing it triggers a scan, and every new Dependabot alert opens an investigation.

For a quick start without an App, set `GITHUB_TOKEN` to a fine-grained PAT with contents and pull-request write access.

## API
All endpoints except `/api/health` and the webhook require `Authorization: Bearer $ADMIN_TOKEN`. The OpenAPI docs are at `/docs`.

| Method | Path | |
|---|---|---|
| `POST` | `/api/scans` `{repo_url, ref?}` | scan every pinned dependency and open investigations |
| `POST` | `/api/investigations` `{repo_url, package, ecosystem?, version?, advisory_ids?, ref?}` | investigate one package |
| `GET` | `/api/investigations[?status=]` · `/api/investigations/{id}` | list, or get the full report with its timeline |
| `POST` | `/api/investigations/{id}/decision` `{approved, comment?, by?}` | resume the paused graph |
| `GET` | `/api/investigations/{id}/patch` | download the fix as a `.patch` |
| `POST` | `/api/investigations/{id}/retry` | re-run a failed or rejected investigation |
| `POST` | `/api/webhooks/github` | GitHub App webhook receiver (HMAC-verified) |

## Security model
* Untrusted repository code runs only in throw-away containers: as uid 10001, with `--cap-drop ALL`, `no-new-privileges`, CPU, memory and PID limits, and `--network none` during tests.
* Tokens are never written into git remotes or checkpointed state. GitHub App installation tokens are short-lived and cached in memory.
* Webhooks are verified with HMAC-SHA256. API comparisons are constant-time.
* No branch is pushed without an explicit human approval, and that approval is audited.

## Configuration
See `app/config.py`. The main settings are `OPENAI_MODEL`, `ADVISORY_SOURCE` (`osv` | `fixtures`), `SANDBOX_MODE` (`docker` | `local`), `SANDBOX_INSTALL_NETWORK`, `MAX_REMEDIATION_ATTEMPTS` and `MAX_CONCURRENT_RUNS`.

Supported ecosystems: **PyPI** (requirements files, pyproject) and **npm** (package.json + lockfile).

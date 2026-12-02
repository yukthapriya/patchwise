"""Runtime configuration, loaded from environment variables (12-factor)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="", extra="ignore")

    # --- core ---
    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/patchwise"
    admin_token: str = "change-me"           # bearer token for API + dashboard
    public_url: str = "http://localhost:8000"
    workspace_dir: Path = Path("/tmp/patchwise-work")
    max_concurrent_runs: int = 4

    # --- LLM (OpenAI Responses API) ---
    openai_api_key: str | None = None
    openai_model: str = "gpt-5.1"
    openai_embedding_model: str = "text-embedding-3-small"
    embedding_dim: int = 256

    # --- advisories ---
    # "osv" queries api.osv.dev live; "fixtures" uses the bundled offline advisory DB
    advisory_source: str = "osv"
    osv_api: str = "https://api.osv.dev/v1"

    # --- GitHub ---
    github_token: str | None = None          # PAT (simple mode)
    github_app_id: str | None = None         # GitHub App (recommended)
    github_app_private_key: str | None = None
    github_webhook_secret: str | None = None
    github_api: str = "https://api.github.com"
    git_author_name: str = "Patchwise Bot"
    git_author_email: str = "bot@patchwise.dev"

    # --- sandbox ---
    sandbox_mode: str = "docker"             # docker | local
    sandbox_image: str = "patchwise-sandbox:latest"
    sandbox_timeout: int = 600
    sandbox_memory: str = "1g"
    sandbox_cpus: str = "1.0"
    sandbox_install_network: str = "bridge"  # network for dependency install step
    sandbox_pass_proxy: bool = False
    sandbox_uid: int = 10001         # forward HTTPS_PROXY + CA bundle into sandbox

    # --- workflow ---
    max_remediation_attempts: int = 3
    auto_investigate_webhooks: bool = True


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    for prefix in ("postgres://", "postgresql://"):   # PaaS-style URLs -> psycopg3 driver
        if s.database_url.startswith(prefix):
            s.database_url = "postgresql+psycopg://" + s.database_url[len(prefix):]
    s.workspace_dir.mkdir(parents=True, exist_ok=True)
    return s

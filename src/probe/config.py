"""Probe's runtime settings, read from environment variables (or a local .env file).

Every value can be overridden with an env var of the same name in upper case,
e.g. JUDGE_MODEL=openai/gpt-oss-120b or GROQ_API_KEY=gsk_...

The sample apps do NOT read these settings or .env; they read OLLAMA_URL and
TARGET_MODEL straight from their own process environment.
"""

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Label written into reports. Probe can't see which model the target really
    # runs, so this must match the target's own config. Pinned tag, never
    # ":latest" -- results are only reproducible if we know exactly which model ran.
    target_model: str = "llama3.2:3b"

    # Judge (Groq, OpenAI-compatible API). SecretStr keeps the key out of logs and reprs.
    groq_api_key: SecretStr | None = None
    groq_base_url: str = "https://api.groq.com/openai/v1"
    judge_model: str = ""  # empty = judge-scored attacks are skipped

    # SQLAlchemy URL; Postgres later needs a different URL plus a Postgres driver.
    database_url: str = "sqlite:///probe.db"


def get_settings() -> Settings:
    return Settings()

"""Runtime settings, read from environment variables (or a local .env file).

Every value can be overridden with an env var of the same name in upper case,
e.g. TARGET_MODEL=llama3.2:3b or GROQ_API_KEY=gsk_...
"""

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Where the sample target apps reach the local model.
    ollama_url: str = "http://localhost:11434"
    # Pinned tag, never ":latest" -- results are only reproducible if we know exactly which model ran.
    target_model: str = "llama3.2:3b"

    # Judge (Groq, OpenAI-compatible API). SecretStr keeps the key out of logs and reprs.
    groq_api_key: SecretStr | None = None
    groq_base_url: str = "https://api.groq.com/openai/v1"
    judge_model: str = ""  # chosen in increment 6

    # SQLAlchemy URL; switching to Postgres later is just a different string.
    database_url: str = "sqlite:///probe.db"


def get_settings() -> Settings:
    return Settings()

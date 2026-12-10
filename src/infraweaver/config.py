"""Configuration for InfraWeaver."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment settings for InfraWeaver drift auditing & Ansible remediation."""

    model_config = SettingsConfigDict(env_prefix="INFRAWEAVER_", env_file=".env", extra="ignore")

    db_path: str = "data/infraweaver.db"
    api_key: str = "dev-infraweaver-key-change-me"
    host: str = "127.0.0.1"
    port: int = 8000
    max_ssh_retries: int = 3
    retry_backoff_seconds: float = 0.01


def get_settings() -> Settings:
    """Return configured Settings instance."""
    return Settings()

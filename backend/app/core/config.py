from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    openrouter_api_key: str = ""
    openrouter_model: str = "openai/gpt-4o-mini"
    openrouter_fallback_models: str = "google/gemma-4-31b-it:free,nvidia/nemotron-3-ultra-550b-a55b:free,nvidia/nemotron-3.5-lightning:free"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"

    sentinel_host: str = "0.0.0.0"
    sentinel_port: int = 8000
    database_url: str = "sqlite:///./sentinel.db"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    ingest_interval_seconds: float = 5.0
    simulated_attack_rate: float = 0.15

    alert_webhook_url: str = ""
    alert_min_risk: float = 70.0

    auth_secret: str = "sentinel-dev-secret-change-me"
    auth_enabled: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

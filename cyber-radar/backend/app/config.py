from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables. Secrets never leave the backend."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: Literal["development", "production", "test"] = "development"
    database_url: str = "postgresql+psycopg://radar:radar@localhost:5432/radar"
    redis_url: str = "redis://localhost:6379/0"
    log_level: str = "INFO"

    public_origin: str = "http://localhost:8090"
    cookie_secure: bool = False
    session_hours: int = 12
    trusted_proxy: bool = False

    admin_email: str = ""
    admin_password: SecretStr = SecretStr("")
    organization_name: str = "Default organization"

    cloudflare_api_token: SecretStr = SecretStr("")
    otx_api_key: SecretStr = SecretStr("")
    abuseipdb_api_key: SecretStr = SecretStr("")
    ripestat_sourceapp: str = "global-cyber-threat-radar"
    ris_live_client: str = "global-cyber-threat-radar"

    cloudflare_enabled: bool = True
    ripestat_enabled: bool = True
    ris_live_enabled: bool = True
    otx_enabled: bool = True
    cisa_enabled: bool = True
    abuseipdb_enabled: bool = True

    abuseipdb_blacklist_limit: int = Field(default=2000, ge=1, le=10000)
    otx_initial_days: int = Field(default=14, ge=1, le=90)
    cisa_advisory_backfill: int = Field(default=120, ge=1, le=1000)
    enrichment_batch: int = Field(default=15, ge=0, le=1000)

    raw_retention_days: int = Field(default=14, ge=1)
    bgp_update_retention_days: int = Field(default=7, ge=1)
    observation_retention_days: int = Field(default=365, ge=30)

    @field_validator("public_origin")
    @classmethod
    def strip_slash(cls, v: str) -> str:
        return v.rstrip("/")

    def require_production_safety(self) -> None:
        if self.environment == "production" and not (
            self.cookie_secure and self.public_origin.startswith("https://")
        ):
            raise RuntimeError("Production needs COOKIE_SECURE=true and an https PUBLIC_ORIGIN")


@lru_cache
def get_settings() -> Settings:
    return Settings()

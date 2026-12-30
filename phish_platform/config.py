"""Settings, read from environment variables that start with PH_."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOCAL_PASSWORD = "phish-hunter-local-only"  # noqa: S105 - refused in production below


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PH_", extra="ignore")

    env: Literal["development", "production"] = "development"
    database_url: str = f"postgresql+psycopg://phish:{LOCAL_PASSWORD}@localhost:5432/phish"
    db_pool_size: int = 10
    public_url: str = "http://localhost:8080"
    allow_registration: bool = True
    session_hours: int = 12
    secure_cookies: bool | None = None  # Defaults to on when public_url is https.
    max_body_bytes: int = 256_000

    worker_scans: int = 2          # Scans one worker process runs at once.
    scan_threads: int = 20         # Parallel lookups inside one scan.
    scan_max_minutes: int = 90
    org_active_scans: int = 5      # Queued and running scans one organisation may have.
    max_attempts: int = 3

    virustotal_api_key: str = ""
    virustotal_per_scan: int = 20
    scoring_file: str = ""
    log_level: str = "INFO"

    @property
    def cookies_secure(self) -> bool:
        return self.public_url.startswith("https://") if self.secure_cookies is None else self.secure_cookies

    @model_validator(mode="after")
    def _production_is_safe(self):
        if self.env == "production":
            if LOCAL_PASSWORD in self.database_url or "change-me" in self.database_url:
                raise ValueError("set a real database password before running in production")
            if not self.cookies_secure:
                raise ValueError("production needs an https PH_PUBLIC_URL so session cookies are encrypted")
        return self


@lru_cache
def settings() -> Settings:
    return Settings()

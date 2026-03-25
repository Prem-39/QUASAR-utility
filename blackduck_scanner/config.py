"""Configuration management — loads settings from environment variables and .env file."""

from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass, field

from dotenv import load_dotenv


def _load_env() -> None:
    """Load .env from project root if present."""
    env_path = pathlib.Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists():
        load_dotenv(env_path)


_load_env()


@dataclass(frozen=True)
class Config:
    """Immutable application configuration."""

    # --- Credentials (never hardcoded) ---
    access_token: str = field(default_factory=lambda: os.environ.get("BLACKDUCK_ACCESS_TOKEN", ""))

    # --- Browser settings ---
    headless: bool = field(
        default_factory=lambda: os.environ.get("BLACKDUCK_HEADLESS", "false").lower() == "true"
    )
    slow_mo: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_SLOW_MO", "0"))
    )
    browser_timeout_ms: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_TIMEOUT_MS", "60000"))
    )

    # --- Session persistence ---
    session_dir: str = field(
        default_factory=lambda: os.environ.get(
            "BLACKDUCK_SESSION_DIR",
            str(pathlib.Path(__file__).resolve().parent.parent / ".sessions"),
        )
    )

    # --- Scraping tuning ---
    max_retries: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_MAX_RETRIES", "3"))
    )
    retry_delay_seconds: float = field(
        default_factory=lambda: float(os.environ.get("BLACKDUCK_RETRY_DELAY", "5"))
    )
    page_load_wait_ms: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_PAGE_LOAD_WAIT_MS", "5000"))
    )
    pagination_wait_ms: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_PAGINATION_WAIT_MS", "2000"))
    )

    # --- Parallelism ---
    max_parallel: int = field(
        default_factory=lambda: int(os.environ.get("BLACKDUCK_MAX_PARALLEL", "3"))
    )

    # --- Output ---
    output_dir: str = field(
        default_factory=lambda: os.environ.get("BLACKDUCK_OUTPUT_DIR", "output")
    )

    def validate(self) -> list[str]:
        """Return list of validation errors (empty if valid)."""
        errors: list[str] = []
        if not self.access_token:
            errors.append("BLACKDUCK_ACCESS_TOKEN is not set")
        return errors

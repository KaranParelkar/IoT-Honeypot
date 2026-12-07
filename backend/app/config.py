"""Environment-driven settings. No secrets, no hard-coded paths."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default)).expanduser()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    """Everything the collector, analyzer and API need about their environment."""

    db_path: Path
    log_dir: Path
    static_dir: Path
    rules_path: Path
    poll_interval_s: float
    retention_days: int
    stale_degraded_s: int
    stale_down_s: int
    event_page_limit: int
    demo_mode: bool
    log_level: str

    # Local LLM (Ollama on the host, CPU only).
    llm_enabled: bool = True
    llm_base_url: str = "http://host.docker.internal:11434"
    llm_model: str = "qwen2.5:1.5b"
    llm_timeout_s: float = 20.0
    llm_interval_s: float = 60.0
    llm_min_score: int = 40
    llm_window_min: int = 60
    llm_max_ips: int = 4

    # EDR integration (inbound pull only).
    edr_api_token: str = ""
    edr_max_limit: int = 1000

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=_env_path("DB_PATH", "./data/db/honeypot.db"),
            log_dir=_env_path("LOG_DIR", "./data/logs"),
            static_dir=_env_path("STATIC_DIR", ""),
            rules_path=_env_path("RULES_PATH", ""),
            poll_interval_s=_env_float("COLLECTOR_POLL_S", 1.0),
            retention_days=_env_int("EVENT_RETENTION_DAYS", 30),
            stale_degraded_s=_env_int("DECOY_STALE_DEGRADED_S", 300),
            stale_down_s=_env_int("DECOY_STALE_DOWN_S", 1800),
            event_page_limit=_env_int("EVENT_PAGE_LIMIT", 1000),
            demo_mode=_env_bool("DEMO_MODE", False),
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
            llm_enabled=_env_bool("LLM_ENABLED", True),
            llm_base_url=os.environ.get("OLLAMA_BASE_URL", "http://host.docker.internal:11434").rstrip("/"),
            llm_model=os.environ.get("OLLAMA_MODEL", "qwen2.5:1.5b"),
            llm_timeout_s=_env_float("OLLAMA_TIMEOUT_S", 20.0),
            llm_interval_s=_env_float("LLM_INTERVAL_S", 60.0),
            llm_min_score=_env_int("LLM_MIN_SCORE", 40),
            llm_window_min=_env_int("LLM_WINDOW_MIN", 60),
            llm_max_ips=_env_int("LLM_MAX_IPS", 4),
            edr_api_token=os.environ.get("EDR_API_TOKEN", "").strip(),
            edr_max_limit=_env_int("EDR_MAX_LIMIT", 1000),
        )


settings = Settings.from_env()

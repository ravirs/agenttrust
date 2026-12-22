"""Settings, read from the environment once at startup."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_url: str
    data_dir: Path  # signing key, argument-hash key and checkpoints
    checkpoint_seconds: float
    hold_ttl_seconds: int
    console_dir: Path | None

    @classmethod
    def from_env(cls) -> "Settings":
        console = os.environ.get("AGENTTRUST_CONSOLE_DIR", "console/dist")
        return cls(
            database_url=os.environ.get(
                "AGENTTRUST_DATABASE_URL", "postgresql://agenttrust:agenttrust@localhost:5432/agenttrust"
            ),
            data_dir=Path(os.environ.get("AGENTTRUST_DATA_DIR", "data")),
            checkpoint_seconds=float(os.environ.get("AGENTTRUST_CHECKPOINT_SECONDS", "10")),
            hold_ttl_seconds=int(os.environ.get("AGENTTRUST_HOLD_TTL_SECONDS", "900")),
            console_dir=Path(console) if Path(console, "index.html").exists() else None,
        )

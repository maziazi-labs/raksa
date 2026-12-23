"""Every setting the engine reads, in one typed place.

No module calls `os.environ` on its own. The process reads the environment once,
at start-up, and hands a `Settings` object to the components that need it.
Tests build `Settings(...)` directly, so they never depend on the environment.

A missing credential is not an error here. The component that needs the key
reports `LLM_PROVIDER_ERROR` or falls back to a cheaper runner.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_serializer
from pydantic_settings import BaseSettings, SettingsConfigDict

SandboxPreference = Literal["auto", "e2b", "docker"]

#: What a secret looks like once it has been serialised. Never the real value.
REDACTED = "**********"

#: Where the built dashboard lives. The API mounts it when the directory exists.
DEFAULT_WEB_DIST = Path(__file__).resolve().parent.parent / "web" / "dist"

__all__ = ["DEFAULT_WEB_DIST", "REDACTED", "SandboxPreference", "Settings", "get_settings"]


class Settings(BaseSettings):
    """The configuration of one Raksa process.

    Every field names the environment variable it reads. A key that is not set
    stays empty: the component that needs it decides what to do about that.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
        populate_by_name=True,
    )

    # --- LLM provider -----------------------------------------------------
    llm_base_url: str = Field(
        default="https://openrouter.ai/api/v1", validation_alias="RAKSA_LLM_BASE_URL"
    )
    llm_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="RAKSA_LLM_API_KEY")
    llm_model: str = Field(default="", validation_alias="RAKSA_LLM_MODEL")
    fallback_model: str = Field(default="", validation_alias="RAKSA_FALLBACK_MODEL")

    # --- Sandbox ----------------------------------------------------------
    e2b_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="E2B_API_KEY")
    sandbox_preference: SandboxPreference = Field(
        default="auto", validation_alias="RAKSA_SANDBOX_PREFERENCE"
    )

    # --- Budget of one scan ----------------------------------------------
    total_scan_timeout_seconds: int = Field(
        default=60, gt=0, validation_alias="RAKSA_TOTAL_SCAN_TIMEOUT_SECONDS"
    )
    max_llm_calls: int = Field(default=8, gt=0, validation_alias="RAKSA_MAX_LLM_CALLS")
    max_patch_attempts: int = Field(default=2, ge=0, validation_alias="RAKSA_MAX_PATCH_ATTEMPTS")

    # --- Storage ----------------------------------------------------------
    ledger_path: Path = Field(
        default=Path(".raksa/ledger.sqlite3"), validation_alias="RAKSA_LEDGER_PATH"
    )
    workspace_root: Path = Field(default=Path("."), validation_alias="RAKSA_WORKSPACE_ROOT")

    # --- Dashboard --------------------------------------------------------
    web_dist: Path = Field(default=DEFAULT_WEB_DIST, validation_alias="RAKSA_WEB_DIST")

    @field_serializer("llm_api_key", "e2b_api_key", when_used="json")
    def _mask_secret(self, value: SecretStr) -> str:
        """Keep the key out of every serialised settings object.

        A serialised settings object reaches logs, reports and API responses.
        The python-mode dump keeps the `SecretStr` itself, so the value stays
        available through `settings.llm_api_key.get_secret_value()`.
        """
        return REDACTED if value.get_secret_value() else ""


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Read the environment once per process and keep the result."""
    return Settings()

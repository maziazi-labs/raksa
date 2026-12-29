"""Every setting the engine reads, in one typed place.

No module calls `os.environ` on its own. The process reads the environment once,
at start-up, and hands a `Settings` object to the components that need it.
Tests build `Settings(...)` directly, so they never depend on the environment.

A missing credential is not an error here. The component that needs the key
reports `LLM_PROVIDER_ERROR` or falls back to a cheaper runner.
"""

from functools import lru_cache
from ipaddress import ip_network
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, SecretStr, field_serializer, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SandboxPreference = Literal["auto", "daytona", "docker"]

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
        # An error of the whole object would print every value it was built from.
        hide_input_in_errors=True,
    )

    # --- LLM provider -----------------------------------------------------
    llm_base_url: str = Field(
        default="https://openrouter.ai/api/v1", validation_alias="RAKSA_LLM_BASE_URL"
    )
    llm_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="RAKSA_LLM_API_KEY")
    llm_model: str = Field(default="", validation_alias="RAKSA_LLM_MODEL")
    fallback_model: str = Field(default="", validation_alias="RAKSA_FALLBACK_MODEL")

    # --- Sandbox ----------------------------------------------------------
    daytona_api_key: SecretStr = Field(default=SecretStr(""), validation_alias="DAYTONA_API_KEY")
    sandbox_preference: SandboxPreference = Field(
        default="auto", validation_alias="RAKSA_SANDBOX_PREFERENCE"
    )
    public_demo: bool = Field(default=False, validation_alias="RAKSA_PUBLIC_DEMO")

    # --- Rate limiting ----------------------------------------------------
    trusted_proxy_cidrs: str = Field(
        default="127.0.0.0/8,::1/128", validation_alias="RAKSA_TRUSTED_PROXY_CIDRS"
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
    ledger_ephemeral: bool = Field(default=False, validation_alias="RAKSA_LEDGER_EPHEMERAL")
    workspace_root: Path = Field(default=Path("."), validation_alias="RAKSA_WORKSPACE_ROOT")

    # --- Dashboard --------------------------------------------------------
    web_dist: Path = Field(default=DEFAULT_WEB_DIST, validation_alias="RAKSA_WEB_DIST")

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def _every_trusted_proxy_cidr_parses(cls, value: str) -> str:
        """Reject a malformed range at start-up, not at the first request."""
        for part in value.split(","):
            if not part.strip():
                continue
            try:
                ip_network(part.strip(), strict=False)
            except ValueError as error:
                raise ValueError(f"invalid trusted proxy address {part.strip()!r}") from error
        return value

    @property
    def trusted_proxies(self) -> tuple[str, ...]:
        """The peer ranges whose `X-Forwarded-For` header the API may trust."""
        return tuple(part.strip() for part in self.trusted_proxy_cidrs.split(",") if part.strip())

    @model_validator(mode="after")
    def _the_public_demo_never_uses_docker(self) -> Self:
        """Refuse to run the code of strangers on the host of the public demo."""
        if self.public_demo and self.sandbox_preference == "docker":
            raise ValueError(
                "RAKSA_PUBLIC_DEMO=true cannot be combined with RAKSA_SANDBOX_PREFERENCE=docker"
            )
        return self

    @field_serializer("llm_api_key", "daytona_api_key", when_used="json")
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

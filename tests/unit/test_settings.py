"""The settings object is the only place that reads the environment."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from raksa_core.settings import Settings, get_settings

ENV_EXAMPLE = Path(__file__).resolve().parents[2] / ".env.example"

A_KEY = "sk-test-8f3c1a-do-not-leak"


def _variables_in_env_example() -> set[str]:
    """Every variable the example file names, with or without a value."""
    names: set[str] = set()
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        names.add(stripped.split("=", 1)[0].strip())
    return names


def _variables_read_by_settings() -> set[str]:
    """Every variable the settings class reads."""
    names: set[str] = set()
    for field in Settings.model_fields.values():
        alias = field.validation_alias
        assert isinstance(alias, str), f"{field} must name exactly one environment variable"
        names.add(alias)
    return names


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The developer's own shell must not decide what a test sees."""
    for name in _variables_read_by_settings():
        monkeypatch.delenv(name, raising=False)


def test_defaults_match_the_documented_budget() -> None:
    settings = Settings(_env_file=None)

    assert settings.total_scan_timeout_seconds == 60
    assert settings.max_llm_calls == 8
    assert settings.max_patch_attempts == 2
    assert settings.sandbox_preference == "auto"


def test_env_example_lists_exactly_the_variables_the_class_reads() -> None:
    assert _variables_in_env_example() == _variables_read_by_settings()


def test_a_missing_key_is_not_an_error() -> None:
    settings = Settings(_env_file=None)

    assert settings.llm_api_key.get_secret_value() == ""
    assert settings.daytona_api_key.get_secret_value() == ""


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAKSA_LLM_API_KEY", A_KEY)
    monkeypatch.setenv("RAKSA_LLM_MODEL", "some/model")
    monkeypatch.setenv("RAKSA_MAX_LLM_CALLS", "3")
    monkeypatch.setenv("RAKSA_SANDBOX_PREFERENCE", "docker")

    settings = Settings(_env_file=None)

    assert settings.llm_api_key.get_secret_value() == A_KEY
    assert settings.llm_model == "some/model"
    assert settings.max_llm_calls == 3
    assert settings.sandbox_preference == "docker"


def test_an_empty_variable_falls_back_to_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """A blank variable is an unset variable, not a broken one."""
    monkeypatch.setenv("RAKSA_MAX_LLM_CALLS", "")
    monkeypatch.setenv("RAKSA_SANDBOX_PREFERENCE", "")
    monkeypatch.setenv("RAKSA_LLM_API_KEY", "")

    settings = Settings(_env_file=None)

    assert settings.max_llm_calls == 8
    assert settings.sandbox_preference == "auto"
    assert settings.llm_api_key.get_secret_value() == ""


def test_repr_and_json_dump_never_show_the_key() -> None:
    settings = Settings(_env_file=None, llm_api_key=A_KEY, daytona_api_key=A_KEY)

    assert A_KEY not in repr(settings)
    assert A_KEY not in settings.model_dump_json()
    assert A_KEY not in settings.model_dump_json(exclude_unset=False)
    assert A_KEY not in repr(settings.model_dump())


def test_the_key_stays_reachable_for_the_component_that_needs_it() -> None:
    settings = Settings(_env_file=None, llm_api_key=A_KEY)

    assert settings.llm_api_key.get_secret_value() == A_KEY


def test_an_unknown_sandbox_preference_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, sandbox_preference="podman")


def test_e2b_is_no_longer_a_sandbox_preference() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, sandbox_preference="e2b")


def test_a_process_is_not_a_public_demo_unless_it_says_so() -> None:
    settings = Settings(_env_file=None)

    assert settings.public_demo is False
    assert settings.ledger_ephemeral is False


def test_the_demo_flags_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAKSA_PUBLIC_DEMO", "true")
    monkeypatch.setenv("RAKSA_LEDGER_EPHEMERAL", "true")

    settings = Settings(_env_file=None)

    assert settings.public_demo is True
    assert settings.ledger_ephemeral is True


def test_the_public_demo_refuses_docker_and_never_shows_a_key() -> None:
    with pytest.raises(ValidationError) as caught:
        Settings(
            _env_file=None,
            llm_api_key=A_KEY,
            daytona_api_key=A_KEY,
            public_demo=True,
            sandbox_preference="docker",
        )

    message = str(caught.value)
    assert "RAKSA_PUBLIC_DEMO" in message
    assert A_KEY not in message
    # pydantic shortens the input, so a leak would show only the start of a key.
    assert A_KEY[:4] not in message
    assert "input_value" not in message


@pytest.mark.parametrize("preference", ["auto", "daytona"])
def test_the_public_demo_accepts_every_other_preference(preference: str) -> None:
    settings = Settings(_env_file=None, public_demo=True, sandbox_preference=preference)

    assert settings.sandbox_preference == preference


def test_the_trusted_proxy_cidrs_default_to_loopback_only() -> None:
    settings = Settings(_env_file=None)

    assert settings.trusted_proxies == ("127.0.0.0/8", "::1/128")


def test_the_trusted_proxy_cidrs_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAKSA_TRUSTED_PROXY_CIDRS", "10.0.0.0/8, 172.16.0.0/12")

    settings = Settings(_env_file=None)

    assert settings.trusted_proxies == ("10.0.0.0/8", "172.16.0.0/12")


def test_an_invalid_trusted_proxy_cidr_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, trusted_proxy_cidrs="10.0.0.0/8,not-a-cidr")


def test_get_settings_reads_the_environment_once(monkeypatch: pytest.MonkeyPatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("RAKSA_LLM_MODEL", "first/model")

    first = get_settings()
    monkeypatch.setenv("RAKSA_LLM_MODEL", "second/model")

    assert get_settings() is first
    assert get_settings().llm_model == "first/model"
    get_settings.cache_clear()

"""The runner order, line by line, and what a selection may and may not touch."""

import pytest
from pydantic import SecretStr

from raksa_core.sandbox.selection import Selection, select_runner
from raksa_core.settings import SandboxPreference, Settings

DAYTONA = "LIVE_DAYTONA_SANDBOX"
DOCKER = "LIVE_DOCKER_SANDBOX"


def _settings(
    *,
    key: str = "",
    preference: SandboxPreference = "auto",
    public_demo: bool = False,
) -> Settings:
    return Settings(
        _env_file=None,
        daytona_api_key=SecretStr(key),
        sandbox_preference=preference,
        public_demo=public_demo,
    )


def _reasons(selection: Selection) -> dict[str, str]:
    return dict(selection.skipped)


class _Daemon:
    """A docker check that counts how often it was asked."""

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.asked = 0

    def __call__(self) -> bool:
        self.asked += 1
        return self.answer


# --- auto -------------------------------------------------------------------


def test_auto_prefers_daytona_and_keeps_docker_as_the_next_candidate() -> None:
    selection = select_runner(_settings(key="k"), _Daemon(True))

    assert selection.candidates == (DAYTONA, DOCKER)
    assert selection.skipped == ()


def test_auto_with_a_key_and_no_daemon_has_daytona_alone() -> None:
    selection = select_runner(_settings(key="k"), _Daemon(False))

    assert selection.candidates == (DAYTONA,)
    assert DOCKER in _reasons(selection)


def test_auto_without_a_key_uses_docker_when_the_daemon_answers() -> None:
    selection = select_runner(_settings(), _Daemon(True))

    assert selection.candidates == (DOCKER,)
    assert "DAYTONA_API_KEY" in _reasons(selection)[DAYTONA]


def test_auto_with_nothing_available_degrades_and_says_why() -> None:
    selection = select_runner(_settings(), _Daemon(False))

    assert selection.candidates == ()
    assert set(_reasons(selection)) == {DAYTONA, DOCKER}


# --- the public demo ----------------------------------------------------------


def test_the_public_demo_never_has_docker_even_when_the_daemon_answers() -> None:
    selection = select_runner(_settings(key="k", public_demo=True), _Daemon(True))

    assert selection.candidates == (DAYTONA,)
    assert "public demo" in _reasons(selection)[DOCKER]


def test_the_public_demo_without_a_key_degrades_even_when_the_daemon_answers() -> None:
    selection = select_runner(_settings(public_demo=True), _Daemon(True))

    assert selection.candidates == ()
    assert set(_reasons(selection)) == {DAYTONA, DOCKER}


def test_the_public_demo_does_not_even_ask_the_docker_daemon() -> None:
    daemon = _Daemon(True)

    select_runner(_settings(key="k", public_demo=True), daemon)

    assert daemon.asked == 0


def test_a_forced_docker_stays_out_of_the_public_demo_when_the_settings_are_bypassed() -> None:
    # The settings refuse this pair. A Settings object that skipped validation
    # must still not put Docker on the host of the public demo.
    settings = Settings.model_construct(
        daytona_api_key=SecretStr("k"), sandbox_preference="docker", public_demo=True
    )

    selection = select_runner(settings, _Daemon(True))

    assert selection.candidates == ()
    assert "public demo" in _reasons(selection)[DOCKER]


def test_the_settings_refuse_the_public_demo_with_docker_forced() -> None:
    with pytest.raises(ValueError, match="RAKSA_PUBLIC_DEMO"):
        _settings(preference="docker", public_demo=True)


# --- forced runners -----------------------------------------------------------


def test_forced_daytona_ignores_docker_even_when_the_daemon_answers() -> None:
    selection = select_runner(_settings(key="k", preference="daytona"), _Daemon(True))

    assert selection.candidates == (DAYTONA,)
    assert DOCKER in _reasons(selection)


def test_forced_daytona_without_a_key_degrades() -> None:
    selection = select_runner(_settings(preference="daytona"), _Daemon(True))

    assert selection.candidates == ()
    assert "DAYTONA_API_KEY" in _reasons(selection)[DAYTONA]


def test_forced_docker_ignores_a_daytona_key() -> None:
    selection = select_runner(_settings(key="k", preference="docker"), _Daemon(True))

    assert selection.candidates == (DOCKER,)
    assert DAYTONA in _reasons(selection)


def test_forced_docker_without_a_daemon_degrades() -> None:
    selection = select_runner(_settings(key="k", preference="docker"), _Daemon(False))

    assert selection.candidates == ()
    assert "daemon" in _reasons(selection)[DOCKER]


def test_forced_daytona_never_asks_the_docker_daemon() -> None:
    daemon = _Daemon(True)

    select_runner(_settings(key="k", preference="daytona"), daemon)

    assert daemon.asked == 0


# --- what a selection is --------------------------------------------------------


def test_a_blank_key_counts_as_no_key() -> None:
    selection = select_runner(_settings(key="   "), _Daemon(False))

    assert selection.candidates == ()


def test_a_daemon_check_that_raises_means_no_docker() -> None:
    def broken() -> bool:
        raise OSError("no socket")

    selection = select_runner(_settings(), broken)

    assert selection.candidates == ()
    assert "daemon" in _reasons(selection)[DOCKER]


def test_no_reason_carries_the_key() -> None:
    selection = select_runner(_settings(key="sk-very-secret", public_demo=True), _Daemon(False))

    assert "sk-very-secret" not in repr(selection)


@pytest.mark.parametrize("key", ["", "k"])
@pytest.mark.parametrize("preference", ["auto", "daytona", "docker"])
@pytest.mark.parametrize("public_demo", [False, True])
@pytest.mark.parametrize("daemon", [False, True])
def test_every_runner_is_a_candidate_or_skipped_never_both_never_neither(
    key: str, preference: SandboxPreference, public_demo: bool, daemon: bool
) -> None:
    if public_demo and preference == "docker":
        pytest.skip("the settings refuse this pair")

    selection = select_runner(
        _settings(key=key, preference=preference, public_demo=public_demo), _Daemon(daemon)
    )

    skipped = {mode for mode, _ in selection.skipped}
    assert not skipped & set(selection.candidates)
    assert skipped | set(selection.candidates) == {DAYTONA, DOCKER}
    assert len(set(selection.candidates)) == len(selection.candidates)
    if public_demo:
        assert DOCKER not in selection.candidates


def test_selection_is_immutable() -> None:
    selection = select_runner(_settings(key="k"), _Daemon(True))

    with pytest.raises(AttributeError):
        selection.candidates = ()  # type: ignore[misc]

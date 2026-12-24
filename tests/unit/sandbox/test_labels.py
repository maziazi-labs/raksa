"""Every execution mode says what it isolates, and claims nothing else."""

from typing import get_args

from raksa_core.sandbox.labels import ISOLATION_LABELS
from raksa_core.schemas import ExecutionMode


def test_every_mode_has_exactly_one_sentence() -> None:
    assert set(ISOLATION_LABELS) == set(get_args(ExecutionMode))
    assert len(ISOLATION_LABELS) == 3
    for label in ISOLATION_LABELS.values():
        assert label.endswith(".")
        assert label.count(". ") == 0


def test_no_two_modes_share_a_sentence() -> None:
    assert len(set(ISOLATION_LABELS.values())) == len(ISOLATION_LABELS)


def test_the_daytona_sentence_never_says_microvm() -> None:
    label = ISOLATION_LABELS["LIVE_DAYTONA_SANDBOX"].lower()

    assert "daytona" in label
    assert "microvm" not in label.replace("-", "").replace(" ", "")


def test_the_degraded_sentence_says_that_nothing_ran() -> None:
    assert "did not run" in ISOLATION_LABELS["DEGRADED_STATIC_ONLY"]

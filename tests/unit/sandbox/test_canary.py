"""The canary values of one sandbox are the only proof of an exploit.

The rules these tests pin down come from issue #3 and are recorded in
``docs/public/verification.md``: the value is opaque, fresh per sandbox, and
registered with the redactor the moment it exists.
"""

import re

import pytest

import raksa_core.sandbox.canary as canary_module
from raksa_core.redaction import CANARY_CAPTURED, Redactor
from raksa_core.sandbox.base import CanarySet
from raksa_core.sandbox.canary import (
    CANARY_ENV_VARS,
    CANARY_FILE_PATH,
    CANARY_TYPES,
    CANARY_VALUE_LENGTH,
    canary_env,
    canary_file,
    generate_canaries,
    generate_canary_value,
)

CANARY_FORMAT = re.compile(r"[0-9a-f]{32}")


def test_a_canary_value_is_thirty_two_lowercase_hex_characters() -> None:
    value = generate_canary_value()
    assert CANARY_FORMAT.fullmatch(value)
    assert len(value) == CANARY_VALUE_LENGTH


def test_a_canary_value_carries_no_constant_part() -> None:
    values = generate_canaries(Redactor()).values.values()
    for value in values:
        assert "RAKSA" not in value.upper()
        assert not value.startswith("raksa")


def test_two_sandboxes_share_no_prefix() -> None:
    """A filter on the first characters of one value must not match the next."""
    first = list(generate_canaries(Redactor()).values.values())
    second = list(generate_canaries(Redactor()).values.values())
    for left in first:
        for right in second:
            assert not right.startswith(left[:8])
            assert not left.startswith(right[:8])


def test_two_sandboxes_of_one_scan_never_share_a_value() -> None:
    first = generate_canaries(Redactor()).values.values()
    second = generate_canaries(Redactor()).values.values()
    assert not set(first) & set(second)


def test_every_sandbox_of_a_scan_gets_its_own_values() -> None:
    values = [value for _ in range(20) for value in generate_canaries(Redactor()).values.values()]
    assert len(set(values)) == len(values)


def test_one_set_holds_one_value_per_canary_type() -> None:
    canaries = generate_canaries(Redactor())
    assert set(canaries.values) == set(CANARY_TYPES)


def test_one_set_never_reuses_a_value() -> None:
    values = list(generate_canaries(Redactor()).values.values())
    assert len(set(values)) == len(values)


def test_every_value_is_registered_with_the_redactor() -> None:
    redactor = Redactor()
    canaries = generate_canaries(redactor)
    for value in canaries.values.values():
        assert redactor.redact(f"leaked {value}") == f"leaked {CANARY_CAPTURED}"


def test_a_value_is_registered_before_the_next_one_is_generated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The redactor knows a value before another value exists."""
    events: list[str] = []
    real = canary_module.generate_canary_value

    def spy() -> str:
        events.append("generated")
        return real()

    monkeypatch.setattr(canary_module, "generate_canary_value", spy)

    class _OrderRedactor(Redactor):
        def add_canary(self, value: str) -> None:
            events.append("registered")
            super().add_canary(value)

    redactor = _OrderRedactor()
    canaries = generate_canaries(redactor)
    assert events == ["generated", "registered"] * len(CANARY_TYPES)
    assert redactor.redact(canaries.values["tenant_b"]) == CANARY_CAPTURED


def test_the_target_reads_the_tenant_and_the_sqlite_secret_from_the_environment() -> None:
    canaries = generate_canaries(Redactor())
    env = canary_env(canaries)
    assert env == {
        "RAKSA_CANARY_TENANT_B": canaries.values["tenant_b"],
        "RAKSA_CANARY_SQLITE_SECRET": canaries.values["sqlite_secret"],
    }


def test_the_environment_holds_no_other_canary() -> None:
    canaries = generate_canaries(Redactor())
    env = canary_env(canaries)
    assert set(env) == {name for name, _ in CANARY_ENV_VARS}
    assert canaries.values["file_canary"] not in env.values()
    assert canaries.values["in_memory_marker"] not in env.values()


def test_the_target_reads_the_canary_from_a_read_only_file() -> None:
    canaries = generate_canaries(Redactor())
    planted = canary_file(canaries)
    assert planted.path == CANARY_FILE_PATH == "/etc/raksa_canary.txt"
    assert planted.content == canaries.values["file_canary"]
    assert planted.mode == 0o444


def test_the_in_memory_marker_is_never_written_to_the_sandbox() -> None:
    canaries = generate_canaries(Redactor())
    marker = canaries.values["in_memory_marker"]
    assert marker not in canary_env(canaries).values()
    assert marker not in canary_file(canaries).content


def test_the_values_never_appear_in_a_repr() -> None:
    canaries = generate_canaries(Redactor())
    text = repr(canaries)
    for value in canaries.values.values():
        assert value not in text


def test_the_planted_file_never_prints_its_content() -> None:
    """The file carries a canary value, so it stays out of the repr too."""
    canaries = generate_canaries(Redactor())
    planted = canary_file(canaries)
    assert planted.content not in repr(planted)


def test_a_set_without_the_file_canary_cannot_produce_the_file() -> None:
    with pytest.raises(KeyError):
        canary_file(CanarySet(values={"tenant_b": "0" * 32}))


def test_a_set_without_the_sqlite_secret_cannot_produce_the_environment() -> None:
    with pytest.raises(KeyError):
        canary_env(CanarySet(values={"tenant_b": "0" * 32}))

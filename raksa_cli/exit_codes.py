"""Exit codes of `raksa gate`. CI pipelines depend on these values."""

from typing import Final

from raksa_core.schemas import Verdict

PASS: Final = 0
BLOCK: Final = 1
DEGRADED: Final = 2


def exit_code_for(verdict: Verdict, *, fail_open: bool = False) -> int:
    """Map a verdict to an exit code.

    `PATCHED_VERIFIED` still blocks: the patch is only a proposal until a human applies it.
    """
    if verdict == "PASS_NO_EXPLOIT_CONFIRMED":
        return PASS
    if verdict == "ERROR_DEGRADED":
        return PASS if fail_open else DEGRADED
    return BLOCK

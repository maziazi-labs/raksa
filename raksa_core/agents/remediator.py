"""The patch agent: ask the model for small search-and-replace edits.

LLM-written unified diffs often do not apply, so the model does not write one.
It proposes a `PatchProposal`: edits that each name a file, the lines to
search for and the lines that replace them. `raksa_core.patching` applies the
edits to the original source and builds the diff.

The model reads the redacted and fenced source, the confirmed finding, the
redacted transcripts of the exploit and, on a retry, the failure reason of the
oracle. It has no parameter for a canary value, so none can reach the prompt.

The model writes the impact card, and a card is prose, so code checks it:

- The card never leaves the agent with a secret in it: the redactor runs over
  every field.
- The card may not claim that the patch was verified. The harness adds that
  claim after the new sandbox has decided. A card that makes it is refused.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from raksa_core.agents.prompts import build_patch_prompt
from raksa_core.llm_client import LLMCompletion, StructuredLLM
from raksa_core.redaction import Redactor
from raksa_core.schemas import (
    HttpTranscript,
    ImpactCard,
    PatchProposal,
    SinkInfo,
    StaticScanResult,
    TargetBundle,
)

__all__ = [
    "RemediatorError",
    "RemediatorResult",
    "UnverifiedClaimError",
    "claims_verification",
    "propose_patch",
]

#: Phrases that say the patch passed a check. The prompt forbids them; this
#: is the backstop. The patterns name the patch or the sandbox, so a card that
#: says the old code "did not verify the owner" is not refused.
_VERIFICATION_CLAIM: Final = re.compile(
    r"""
    \b(?:fix|patch|patched|change|edit|solution)\b(?:\s+\w+){0,3}?\s+
        (?:has\ been|have\ been|was|were|is|are|been|already|successfully)\s+
        (?:successfully\s+)?(?:verified|tested|proven|proved|validated|confirmed)\b
    | \b(?:verified|tested|validated|proven|proved)\s+(?:in|by|with|against|using)\s+
        (?:the\s+|a\s+|our\s+)?(?:new\s+)?sandbox\b
    | \bsandbox\s+(?:has\s+)?(?:verified|verifies|confirmed|confirms|proved|proves|
        validated|validates|tested|tests)\s+(?:that\s+)?(?:the\s+|this\s+|our\s+)?
        (?:fix|patch|patched\s+\w+|solution)\b
    | \b(?:fix|patch|patched\s+\w+|solution)\s+(?:passes|passed)\s+(?:all\s+)?(?:of\s+)?
        (?:the\s+)?(?:tests|checks|smoke|oracle)\b
    | \ball\s+(?:the\s+)?(?:tests|checks)\s+pass(?:es|ed)?\b
    | \bverified\s+(?:fix|patch)\b
    """,
    re.IGNORECASE | re.VERBOSE,
)


class RemediatorError(Exception):
    """The model answered, but its proposal cannot be used."""


class UnverifiedClaimError(RemediatorError):
    """The impact card claims that the patch was verified."""

    def __init__(self, field: str) -> None:
        super().__init__(f"the impact card claims in {field!r} that the patch was verified")
        self.field = field


@dataclass(frozen=True, slots=True)
class RemediatorResult:
    """The proposal that may be applied and the call that made it."""

    proposal: PatchProposal
    completion: LLMCompletion[PatchProposal]


def claims_verification(text: str) -> bool:
    """Whether `text` says that the patch was verified, tested or proven."""
    return _VERIFICATION_CLAIM.search(text) is not None


async def propose_patch(
    llm: StructuredLLM,
    bundle: TargetBundle,
    recon: StaticScanResult,
    *,
    confirmed: Sequence[SinkInfo],
    redactor: Redactor,
    transcripts: Sequence[HttpTranscript] = (),
    failure_reason: str | None = None,
) -> RemediatorResult:
    """Ask the model for edits that close the confirmed sinks.

    `redactor` is required: it removes the secrets of the scan, such as the
    canary values and tenant B's credentials, from the prompt and from the
    impact card, whatever the source holds. A caller cannot forget it.

    `failure_reason` is set on a retry: it is the reason that the oracle gave
    for the last patch.

    Raises `ValueError` when `confirmed` is empty, `LLMProviderError` when the
    provider fails, the error of the sanitizer when the source cannot be made
    safe to send, and `UnverifiedClaimError` when the impact card claims that
    the patch was verified.
    """
    if not confirmed:
        raise ValueError("a patch needs at least one confirmed sink")
    prompt = build_patch_prompt(
        bundle,
        recon,
        confirmed=confirmed,
        transcripts=transcripts,
        failure_reason=failure_reason,
        redactor=redactor,
    )
    completion = await llm.complete(
        system=prompt.system, user=prompt.user, response_model=PatchProposal
    )
    card = _checked_card(completion.output.impact_card, redactor)
    proposal = completion.output.model_copy(update={"impact_card": card})
    return RemediatorResult(proposal=proposal, completion=completion)


def _checked_card(card: ImpactCard, redactor: Redactor) -> ImpactCard:
    """The card with its secrets removed, or an error when it claims a verification."""
    fields = {name: redactor.redact(text) for name, text in card.model_dump().items()}
    for name, text in fields.items():
        if claims_verification(text):
            raise UnverifiedClaimError(name)
    return ImpactCard(**fields)

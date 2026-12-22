"""Prompt-injection defense for source code that is sent to an LLM."""


def redact_comments(source: str) -> str:
    """Replace every comment token, keeping code, strings and line numbers unchanged."""
    raise NotImplementedError("comment redaction is not implemented yet")


def fence_untrusted(source: str) -> str:
    """Wrap source in a tag whose name the source cannot predict."""
    raise NotImplementedError("untrusted-code fencing is not implemented yet")

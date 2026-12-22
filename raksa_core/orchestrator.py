"""The five-stage pipeline: recon, attack, remediation, verification, ledger."""

from raksa_core.schemas import ScanResponse, TargetBundle


async def run_gate(bundle: TargetBundle, *, patch: bool = True) -> ScanResponse:
    """Run the pre-merge gate on a bundle.

    `patch=False` stops after a confirmed exploit (`BLOCKED_EXPLOIT_CONFIRMED`).
    """
    raise NotImplementedError("the gate pipeline is not implemented yet")

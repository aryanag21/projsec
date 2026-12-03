"""Remediation verification and prioritised remediation queue API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Request

from app.api.deps import CurrentUserDep
from app.risk.verifier import RemediationVerifier, VerifyFixRequest, VerifyFixResponse

router = APIRouter(tags=["remediation"])


def get_verifier(request: Request) -> RemediationVerifier:
    """Return RemediationVerifier singleton."""
    return cast(RemediationVerifier, request.app.state.remediation_verifier)


VerifierDep = Annotated[RemediationVerifier, Depends(get_verifier)]


@router.post("/findings/{finding_id}/verify", response_model=VerifyFixResponse)
async def verify_finding_remediation(
    finding_id: str,
    payload: VerifyFixRequest,
    user: CurrentUserDep,
    verifier: VerifierDep,
) -> VerifyFixResponse:
    """Run a targeted scoped rescan to verify whether a finding is fixed."""
    return await verifier.verify_finding(finding_id, payload, actor=user)

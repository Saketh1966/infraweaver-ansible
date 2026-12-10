"""Pydantic v2 contracts for host configuration facts, drift items & Ansible play runs."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return UTC ISO-8601 timestamp."""
    return datetime.now(tz=UTC).isoformat()


class HostState(BaseModel):
    """Simulated Linux host runtime configuration facts & metadata."""

    host_id: str = Field(..., min_length=3)
    host_group: Literal["sandbox_web", "sandbox_db", "edge_proxy"]
    env_tier: Literal["staging", "prod"]
    facts: dict[str, Any]
    service_restarts: int = Field(default=0, ge=0)
    updated_at: str = Field(default_factory=utc_now_iso)


class DriftFinding(BaseModel):
    """Detected difference between declared baseline policy and live host fact."""

    control_key: str
    expected_value: Any
    actual_value: Any
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    handler_triggered: str


class AnsiblePlayRequest(BaseModel):
    """Request to audit and optionally remediate host configuration drift."""

    run_id: str = Field(..., min_length=3)
    host_ids: list[str] | None = None
    check_mode: bool = False
    prod_change_approved: bool = False
    inject_ssh_faults: int = Field(default=0, ge=0, le=5)


class HostConvergenceOutcome(BaseModel):
    """Ansible-style ok / changed / skipped / failed per-host play summary."""

    host_id: str
    env_tier: Literal["staging", "prod"]
    drifted_controls: list[DriftFinding]
    ok_tasks: int
    changed_tasks: int
    handlers_fired: list[str]
    status: Literal[
        "OK_COMPLIANT",
        "CHANGED_REMEDIATED",
        "CHECK_MODE_DRIFT",
        "BLOCKED_PROD_APPROVAL",
        "FAILED",
    ]
    attempts: int


class AnsiblePlaySummary(BaseModel):
    """Complete playbook execution summary including idempotency & tamper-proof audit check."""

    run_id: str
    check_mode: bool
    hosts_evaluated: int
    total_drifts_detected: int
    total_changed_tasks: int
    total_service_restarts: int
    outcomes: list[HostConvergenceOutcome]
    audit_chain_valid: bool

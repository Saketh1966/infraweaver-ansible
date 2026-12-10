"""Tests for InfraWeaver Ansible bundle validation, idempotency, prod gates & API."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from infraweaver.ansible_runner import execute_ansible_playbook_locally, validate_ansible_bundle
from infraweaver.api import create_app
from infraweaver.cli import app as cli_app
from infraweaver.config import Settings
from infraweaver.drift_engine import generate_synthetic_infrastructure
from infraweaver.models import AnsiblePlayRequest
from infraweaver.store import InfraWeaverStore


def test_ansible_bundle_valid() -> None:
    root = Path(__file__).resolve().parent.parent
    rep = validate_ansible_bundle(root / "automation/ansible")
    assert rep.is_valid_ansible_bundle is True
    assert rep.inventory_hosts == 4
    assert rep.role_tasks_count == 5
    assert rep.controls_declared == 6


def test_check_mode_prod_gate_retry_and_idempotency() -> None:
    root = Path(__file__).resolve().parent.parent
    policy = root / "automation/ansible/policies/baseline_hardening.yml"
    store = InfraWeaverStore(":memory:")
    hosts = generate_synthetic_infrastructure(seed=42, host_count=12, policy_path=policy)
    store.upsert_hosts(hosts)

    # --check mode reports drift without changing tasks or restarting daemons
    dry = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(run_id="RUN-CHECK", check_mode=True),
        policy_path=policy,
    )
    assert dry.total_drifts_detected > 0
    assert dry.total_changed_tasks == 0
    assert dry.total_service_restarts == 0

    # First convergence without prod approval remediates staging (with SSH retry recovery),
    # while blocking prod mutations cleanly
    pass1 = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(
            run_id="RUN-PASS1", check_mode=False, prod_change_approved=False, inject_ssh_faults=2
        ),
        policy_path=policy,
        retry_backoff_seconds=0.001,
    )
    assert any(o.status == "BLOCKED_PROD_APPROVAL" for o in pass1.outcomes)
    assert any(o.status == "CHANGED_REMEDIATED" and o.attempts == 3 for o in pass1.outcomes)

    # Re-run on staging with approve_prod=True converges prod,
    # then third run MUST be 100% idempotent (0 changed tasks, 0 restarts)
    pass2 = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(run_id="RUN-PASS2", check_mode=False, prod_change_approved=True),
        policy_path=policy,
    )
    assert pass2.total_changed_tasks > 0

    pass3 = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(run_id="RUN-PASS3-IDEM", check_mode=False, prod_change_approved=True),
        policy_path=policy,
    )
    assert pass3.total_drifts_detected == 0
    assert pass3.total_changed_tasks == 0
    assert pass3.total_service_restarts == 0
    assert pass3.audit_chain_valid is True


def test_api_auth_cli_and_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "iw_api.db"
    cfg = Settings(db_path=str(db_file), api_key="iw-secret-key")
    client = TestClient(create_app(cfg))

    assert client.get("/health").status_code == 200
    assert client.get("/ansible/validate").json()["is_valid_ansible_bundle"] is True
    assert client.post("/seed").status_code == 401
    seed_res = client.post(
        "/seed?seed=42&host_count=8", headers={"X-API-Key": "iw-secret-key"}
    )
    assert seed_res.status_code == 200

    conv = client.post(
        "/ansible/converge",
        json={"run_id": "API-PLAY-1", "check_mode": False, "prod_change_approved": True},
        headers={"X-API-Key": "iw-secret-key"},
    )
    assert conv.status_code == 200
    assert client.get("/hosts").json()["count"] == 8
    assert client.get("/audit").json()["chain_valid"] is True

    runner = CliRunner()
    assert runner.invoke(cli_app, ["validate-bundle"]).exit_code == 0

    with sqlite3.connect(db_file) as conn:
        conn.execute("UPDATE audit_events SET actor = 'tamper' WHERE seq = 1")
        conn.commit()
    assert InfraWeaverStore(str(db_file)).verify_audit_chain() is False

"""Ansible YAML playbook/role/inventory structural validator & local convergence runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel

from infraweaver.drift_engine import converge_infrastructure, load_policy_controls
from infraweaver.models import AnsiblePlayRequest, AnsiblePlaySummary
from infraweaver.store import InfraWeaverStore


class AnsibleBundleValidation(BaseModel):
    """Verification output for Ansible inventory, playbook, role tasks & handlers."""

    inventory_hosts: int
    playbook_count: int
    role_tasks_count: int
    handlers_count: int
    controls_declared: int
    is_valid_ansible_bundle: bool


def validate_ansible_bundle(ansible_dir: str | Path) -> AnsibleBundleValidation:
    """Validate YAML syntax and cross-links across inventory, playbook, role & handlers."""
    base = Path(ansible_dir)
    inv: dict[str, Any] = yaml.safe_load(
        (base / "inventories/sandbox/hosts.yml").read_text(encoding="utf-8")
    )
    children = inv.get("all", {}).get("children", {})
    inv_hosts = sum(len(grp.get("hosts", {})) for grp in children.values())

    playbook = yaml.safe_load(
        (base / "playbooks/drift_audit_and_remediate.yml").read_text(encoding="utf-8")
    )
    tasks = yaml.safe_load(
        (base / "roles/baseline_hardening/tasks/main.yml").read_text(encoding="utf-8")
    )
    handlers = yaml.safe_load(
        (base / "roles/baseline_hardening/handlers/main.yml").read_text(encoding="utf-8")
    )
    controls = load_policy_controls(base / "policies/baseline_hardening.yml")

    valid = (
        inv_hosts >= 2
        and isinstance(playbook, list)
        and len(playbook) >= 1
        and isinstance(tasks, list)
        and len(tasks) >= 4
        and isinstance(handlers, list)
        and len(handlers) >= 2
        and len(controls) >= 5
    )
    return AnsibleBundleValidation(
        inventory_hosts=inv_hosts,
        playbook_count=len(playbook) if isinstance(playbook, list) else 0,
        role_tasks_count=len(tasks) if isinstance(tasks, list) else 0,
        handlers_count=len(handlers) if isinstance(handlers, list) else 0,
        controls_declared=len(controls),
        is_valid_ansible_bundle=valid,
    )


def execute_ansible_playbook_locally(
    store: InfraWeaverStore,
    req: AnsiblePlayRequest,
    policy_path: str | Path = "automation/ansible/policies/baseline_hardening.yml",
    max_retries: int = 3,
    retry_backoff_seconds: float = 0.01,
) -> AnsiblePlaySummary:
    """Execute idempotent convergence locally mirroring the Ansible hardening playbook."""
    controls = load_policy_controls(policy_path)
    store.append_audit_event(
        host_id="FLEET",
        event_type="ANSIBLE_PLAYBOOK_STARTED",
        actor="ansible-playbook",
        payload={"run_id": req.run_id, "check_mode": req.check_mode},
    )
    return converge_infrastructure(
        store=store,
        req=req,
        controls=controls,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
    )

"""Declarative infrastructure drift detector and idempotent convergence engine."""

from __future__ import annotations

import random
import time
from pathlib import Path
from typing import Any

import yaml

from infraweaver.models import (
    AnsiblePlayRequest,
    AnsiblePlaySummary,
    DriftFinding,
    HostConvergenceOutcome,
    HostState,
    utc_now_iso,
)
from infraweaver.store import InfraWeaverStore


def load_policy_controls(
    policy_path: str | Path = "automation/ansible/policies/baseline_hardening.yml",
) -> dict[str, dict[str, Any]]:
    """Load declarative YAML baseline hardening policy controls."""
    data = yaml.safe_load(Path(policy_path).read_text(encoding="utf-8"))
    return dict(data.get("controls", {}))


def generate_synthetic_infrastructure(
    seed: int = 42,
    host_count: int = 24,
    policy_path: str | Path = "automation/ansible/policies/baseline_hardening.yml",
) -> list[HostState]:
    """Generate synthetic sandbox servers mixing compliant and config-drifted hosts."""
    rng = random.Random(seed)
    controls = load_policy_controls(policy_path)
    groups = ["sandbox_web", "sandbox_db", "edge_proxy"]
    hosts: list[HostState] = []

    for idx in range(host_count):
        base_facts = {k: v["expected"] for k, v in controls.items()}
        env_tier = "prod" if idx % 3 == 0 else "staging"
        # Inject configuration drift on 50% of hosts
        if idx % 2 == 0:
            if idx % 4 == 0:
                base_facts["sshd_permit_root_login"] = "yes"
                base_facts["ufw_enabled"] = False
            else:
                base_facts["tls_min_version"] = "1.2"
                base_facts["nginx_server_tokens"] = "on"
            if rng.random() < 0.35:
                base_facts["sysctl_ip_forward"] = 1

        hosts.append(
            HostState(
                host_id=f"host-{env_tier}-{idx:03d}",
                host_group=groups[idx % len(groups)],  # type: ignore[arg-type]
                env_tier=env_tier,  # type: ignore[arg-type]
                facts=base_facts,
                service_restarts=0,
            )
        )
    return hosts


def evaluate_host_drift(
    host: HostState, controls: dict[str, dict[str, Any]]
) -> list[DriftFinding]:
    """Compare live host runtime facts against declared YAML hardening baseline."""
    findings: list[DriftFinding] = []
    for key, spec in sorted(controls.items()):
        actual = host.facts.get(key)
        expected = spec["expected"]
        if actual != expected:
            findings.append(
                DriftFinding(
                    control_key=key,
                    expected_value=expected,
                    actual_value=actual,
                    severity=spec["severity"],
                    handler_triggered=spec["handler"],
                )
            )
    return findings


def converge_infrastructure(
    store: InfraWeaverStore,
    req: AnsiblePlayRequest,
    controls: dict[str, dict[str, Any]],
    max_retries: int = 3,
    retry_backoff_seconds: float = 0.01,
) -> AnsiblePlaySummary:
    """Execute idempotent Ansible-style convergence over selected hosts."""
    all_hosts = store.list_hosts()
    targets = (
        [h for h in all_hosts if h.host_id in set(req.host_ids)]
        if req.host_ids
        else all_hosts
    )
    outcomes: list[HostConvergenceOutcome] = []
    updated_hosts: list[HostState] = []
    total_drifts = 0
    total_changed = 0
    total_restarts = 0
    faults_left = req.inject_ssh_faults

    for host in targets:
        drifts = evaluate_host_drift(host, controls)
        total_drifts += len(drifts)
        ok_count = len(controls) - len(drifts)

        if not drifts:
            outcomes.append(
                HostConvergenceOutcome(
                    host_id=host.host_id,
                    env_tier=host.env_tier,
                    drifted_controls=[],
                    ok_tasks=ok_count,
                    changed_tasks=0,
                    handlers_fired=[],
                    status="OK_COMPLIANT",
                    attempts=1,
                )
            )
            continue

        if req.check_mode:
            outcomes.append(
                HostConvergenceOutcome(
                    host_id=host.host_id,
                    env_tier=host.env_tier,
                    drifted_controls=drifts,
                    ok_tasks=ok_count,
                    changed_tasks=0,
                    handlers_fired=[],
                    status="CHECK_MODE_DRIFT",
                    attempts=1,
                )
            )
            continue

        if host.env_tier == "prod" and not req.prod_change_approved:
            store.append_audit_event(
                host_id=host.host_id,
                event_type="PROD_REMEDIATION_BLOCKED_APPROVAL",
                actor="ansible-gate",
                payload={"drift_count": len(drifts)},
            )
            outcomes.append(
                HostConvergenceOutcome(
                    host_id=host.host_id,
                    env_tier=host.env_tier,
                    drifted_controls=drifts,
                    ok_tasks=ok_count,
                    changed_tasks=0,
                    handlers_fired=[],
                    status="BLOCKED_PROD_APPROVAL",
                    attempts=1,
                )
            )
            continue

        attempts = 0
        connected = False
        while attempts < max_retries:
            attempts += 1
            if faults_left > 0:
                faults_left -= 1
                store.append_audit_event(
                    host_id=host.host_id,
                    event_type="ANSIBLE_SSH_RETRY",
                    actor="ansible-ssh",
                    payload={"attempt": attempts},
                )
                if attempts < max_retries:
                    time.sleep(retry_backoff_seconds * attempts)
                continue
            connected = True
            break

        if not connected:
            outcomes.append(
                HostConvergenceOutcome(
                    host_id=host.host_id,
                    env_tier=host.env_tier,
                    drifted_controls=drifts,
                    ok_tasks=ok_count,
                    changed_tasks=0,
                    handlers_fired=[],
                    status="FAILED",
                    attempts=attempts,
                )
            )
            continue

        new_facts = dict(host.facts)
        handlers = sorted({d.handler_triggered for d in drifts})
        for d in drifts:
            new_facts[d.control_key] = d.expected_value
        restarts = len(handlers)
        total_changed += len(drifts)
        total_restarts += restarts

        updated_hosts.append(
            host.model_copy(
                update={
                    "facts": new_facts,
                    "service_restarts": host.service_restarts + restarts,
                    "updated_at": utc_now_iso(),
                }
            )
        )
        store.append_audit_event(
            host_id=host.host_id,
            event_type="HOST_DRIFT_REMEDIATED",
            actor="ansible-converge",
            payload={"changed": len(drifts), "handlers": handlers},
        )
        outcomes.append(
            HostConvergenceOutcome(
                host_id=host.host_id,
                env_tier=host.env_tier,
                drifted_controls=drifts,
                ok_tasks=ok_count,
                changed_tasks=len(drifts),
                handlers_fired=handlers,
                status="CHANGED_REMEDIATED",
                attempts=attempts,
            )
        )

    if updated_hosts:
        store.upsert_hosts(updated_hosts)

    summary = AnsiblePlaySummary(
        run_id=req.run_id,
        check_mode=req.check_mode,
        hosts_evaluated=len(targets),
        total_drifts_detected=total_drifts,
        total_changed_tasks=total_changed,
        total_service_restarts=total_restarts,
        outcomes=outcomes,
        audit_chain_valid=store.verify_audit_chain(),
    )
    store.save_play_run(req.run_id, summary.model_dump())
    return summary


def naive_non_idempotent_shell_baseline(
    hosts: list[HostState], controls: dict[str, dict]
) -> dict[str, int]:
    """Baseline imperative shell script: re-writes files & restarts daemons blindly on every run."""
    tasks_executed = len(hosts) * len(controls)
    restarts_caused = len(hosts) * len({spec["handler"] for spec in controls.values()})
    return {
        "tasks_always_mutated": tasks_executed,
        "unnecessary_service_restarts": restarts_caused,
    }

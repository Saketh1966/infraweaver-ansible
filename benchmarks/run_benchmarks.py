"""Benchmarks comparing InfraWeaver idempotent Ansible convergence vs Naive shell scripts."""

from __future__ import annotations

import json
import time
from pathlib import Path

import matplotlib.pyplot as plt

from infraweaver.ansible_runner import execute_ansible_playbook_locally, validate_ansible_bundle
from infraweaver.drift_engine import (
    generate_synthetic_infrastructure,
    load_policy_controls,
    naive_non_idempotent_shell_baseline,
)
from infraweaver.models import AnsiblePlayRequest
from infraweaver.store import InfraWeaverStore


def run_benchmarks() -> dict[str, object]:
    root = Path(__file__).resolve().parent.parent
    img_dir = root / "docs" / "images"
    img_dir.mkdir(parents=True, exist_ok=True)
    out_json = root / "benchmarks" / "benchmark_results.json"
    policy = root / "automation/ansible/policies/baseline_hardening.yml"
    controls = load_policy_controls(policy)

    store = InfraWeaverStore(":memory:")
    hosts = generate_synthetic_infrastructure(seed=42, host_count=60, policy_path=policy)
    store.upsert_hosts(hosts)

    t0 = time.perf_counter()
    pass1 = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(run_id="BM-RUN-1", check_mode=False, prod_change_approved=True),
        policy_path=policy,
    )
    pass2 = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(
            run_id="BM-RUN-2-IDEMPOTENT", check_mode=False, prod_change_approved=True
        ),
        policy_path=policy,
    )
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    naive_p1 = naive_non_idempotent_shell_baseline(hosts, controls)
    naive_p2 = naive_non_idempotent_shell_baseline(hosts, controls)

    metrics = {
        "fleet_hosts": len(hosts),
        "controls_per_host": len(controls),
        "two_pass_latency_ms": latency_ms,
        "pass1_drifts_remediated": pass1.total_changed_tasks,
        "pass1_service_restarts": pass1.total_service_restarts,
        "pass2_changed_tasks_on_clean_fleet": pass2.total_changed_tasks,
        "pass2_unnecessary_restarts": pass2.total_service_restarts,
        "idempotency_achieved": (
            pass2.total_changed_tasks == 0 and pass2.total_service_restarts == 0
        ),
        "naive_shell_pass2_changed_tasks": naive_p2["tasks_always_mutated"],
        "naive_shell_pass2_unnecessary_restarts": naive_p2["unnecessary_service_restarts"],
        "naive_two_pass_total_restarts": (
            naive_p1["unnecessary_service_restarts"] + naive_p2["unnecessary_service_restarts"]
        ),
        "audit_chain_valid": store.verify_audit_chain(),
        "ansible_bundle_valid": validate_ansible_bundle(
            root / "automation/ansible"
        ).is_valid_ansible_bundle,
    }
    out_json.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    fig, ax = plt.subplots(figsize=(7.8, 4.4))
    cats = [
        "Pass 1 Tasks\nMutated",
        "Pass 2 Tasks\nMutated (Idempotency)",
        "Pass 2 Service\nRestarts",
    ]
    iw_vals = [
        pass1.total_changed_tasks,
        pass2.total_changed_tasks,
        pass2.total_service_restarts,
    ]
    nv_vals = [
        naive_p1["tasks_always_mutated"],
        naive_p2["tasks_always_mutated"],
        naive_p2["unnecessary_service_restarts"],
    ]
    x = range(len(cats))
    w = 0.34
    ax.bar(
        [i - w / 2 for i in x], iw_vals, width=w, label="InfraWeaver (Ansible)", color="#059669"
    )
    ax.bar(
        [i + w / 2 for i in x],
        nv_vals,
        width=w,
        label="Naive Non-Idempotent Script",
        color="#dc2626",
    )
    ax.set_xticks(list(x))
    ax.set_xticklabels(cats)
    ax.set_ylabel("Host Task Mutations / Service Restarts")
    ax.set_ylim(0, max(nv_vals) * 1.2)
    ax.set_title(f"Configuration Convergence & Idempotency Across {len(hosts)} Sandbox Hosts")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend()
    for i, (a, n) in enumerate(zip(iw_vals, nv_vals, strict=True)):
        ax.text(i - w / 2, a + 6, f"{a}", ha="center", fontsize=9, fontweight="bold")
        ax.text(i + w / 2, n + 6, f"{n}", ha="center", fontsize=9)
    plt.tight_layout()
    plt.savefig(img_dir / "ansible_idempotency_convergence.png", dpi=150)
    plt.close(fig)

    print(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    run_benchmarks()

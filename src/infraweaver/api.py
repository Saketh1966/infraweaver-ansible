"""FastAPI gateway for InfraWeaver drift inspection, Ansible playbook runs & audit."""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status

from infraweaver.ansible_runner import (
    AnsibleBundleValidation,
    execute_ansible_playbook_locally,
    validate_ansible_bundle,
)
from infraweaver.config import Settings, get_settings
from infraweaver.drift_engine import generate_synthetic_infrastructure
from infraweaver.models import AnsiblePlayRequest, AnsiblePlaySummary
from infraweaver.store import InfraWeaverStore


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    store = InfraWeaverStore(cfg.db_path)

    app = FastAPI(
        title="InfraWeaver — Infrastructure Drift & Ansible Remediation API",
        version="0.1.0",
        description="Declarative hardening drift audit & idempotent Ansible convergence API.",
    )
    app.state.settings = cfg
    app.state.store = store

    def verify_api_key(x_api_key: str | None = Header(default=None)) -> None:
        if x_api_key is None or not hmac.compare_digest(x_api_key, cfg.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-API-Key header",
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.1.0",
            "hosts_tracked": len(store.list_hosts()),
            "audit_chain_valid": store.verify_audit_chain(),
        }

    @app.post("/seed", dependencies=[Depends(verify_api_key)])
    def seed_hosts(seed: int = 42, host_count: int = 24) -> dict[str, Any]:
        policy = Path(__file__).resolve().parents[2] / (
            "automation/ansible/policies/baseline_hardening.yml"
        )
        hosts = generate_synthetic_infrastructure(
            seed=seed, host_count=host_count, policy_path=policy
        )
        store.reset()
        store.upsert_hosts(hosts)
        store.append_audit_event(
            host_id="FLEET",
            event_type="SYNTHETIC_INFRA_SEEDED",
            actor="api",
            payload={"hosts": len(hosts), "seed": seed},
        )
        return {"hosts_seeded": len(hosts)}

    @app.post(
        "/ansible/converge",
        response_model=AnsiblePlaySummary,
        dependencies=[Depends(verify_api_key)],
    )
    def run_playbook(req: AnsiblePlayRequest) -> AnsiblePlaySummary:
        policy = Path(__file__).resolve().parents[2] / (
            "automation/ansible/policies/baseline_hardening.yml"
        )
        return execute_ansible_playbook_locally(
            store=store,
            req=req,
            policy_path=policy,
            max_retries=cfg.max_ssh_retries,
            retry_backoff_seconds=cfg.retry_backoff_seconds,
        )

    @app.get("/hosts")
    def list_hosts() -> dict[str, Any]:
        hosts = store.list_hosts()
        return {"count": len(hosts), "hosts": [h.model_dump() for h in hosts]}

    @app.get("/ansible/validate", response_model=AnsibleBundleValidation)
    def validate_bundle() -> AnsibleBundleValidation:
        ansible_dir = Path(__file__).resolve().parents[2] / "automation/ansible"
        return validate_ansible_bundle(ansible_dir)

    @app.get("/audit")
    def get_audit(limit: int = 50) -> dict[str, Any]:
        return {
            "chain_valid": store.verify_audit_chain(),
            "events": store.list_audit_events(limit=limit),
        }

    return app


app = create_app()

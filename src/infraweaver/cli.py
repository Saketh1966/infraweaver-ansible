"""Typer CLI for InfraWeaver drift inspection & Ansible bundle validation."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn

from infraweaver.ansible_runner import execute_ansible_playbook_locally, validate_ansible_bundle
from infraweaver.config import get_settings
from infraweaver.drift_engine import generate_synthetic_infrastructure
from infraweaver.models import AnsiblePlayRequest
from infraweaver.store import InfraWeaverStore

app = typer.Typer(help="InfraWeaver — Config Drift & Ansible Remediation CLI")


@app.command()
def seed(seed_value: int = 42, host_count: int = 24) -> None:
    """Seed local mock sandbox fleet with drifted & compliant Linux hosts."""
    store = InfraWeaverStore(get_settings().db_path)
    hosts = generate_synthetic_infrastructure(seed=seed_value, host_count=host_count)
    store.reset()
    store.upsert_hosts(hosts)
    typer.echo(json.dumps({"hosts_seeded": len(hosts)}, indent=2))


@app.command("validate-bundle")
def validate_bundle(ansible_dir: Path = Path("automation/ansible")) -> None:
    """Validate Ansible inventory, playbook, role tasks, handlers & hardening policy."""
    rep = validate_ansible_bundle(ansible_dir)
    typer.echo(rep.model_dump_json(indent=2))
    if not rep.is_valid_ansible_bundle:
        raise typer.Exit(code=1)


@app.command()
def converge(
    run_id: str = "CLI-RUN-01",
    check_mode: bool = False,
    approve_prod: bool = False,
) -> None:
    """Execute idempotent convergence playbook locally across sandbox hosts."""
    store = InfraWeaverStore(get_settings().db_path)
    res = execute_ansible_playbook_locally(
        store,
        AnsiblePlayRequest(
            run_id=run_id, check_mode=check_mode, prod_change_approved=approve_prod
        ),
    )
    typer.echo(res.model_dump_json(indent=2))


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Launch InfraWeaver FastAPI server."""
    uvicorn.run("infraweaver.api:app", host=host, port=port, reload=False)

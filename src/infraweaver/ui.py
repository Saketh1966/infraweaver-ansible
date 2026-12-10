"""Streamlit infrastructure drift & Ansible convergence console."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from infraweaver.ansible_runner import execute_ansible_playbook_locally, validate_ansible_bundle
from infraweaver.config import get_settings
from infraweaver.drift_engine import generate_synthetic_infrastructure
from infraweaver.models import AnsiblePlayRequest
from infraweaver.store import InfraWeaverStore

st.set_page_config(page_title="InfraWeaver | Config Drift & Ansible", layout="wide")
st.title("InfraWeaver — Infrastructure Drift & Ansible Convergence Console")

store = InfraWeaverStore(get_settings().db_path)

with st.sidebar:
    if st.button("Seed 24 Sandbox Linux Hosts"):
        hosts = generate_synthetic_infrastructure(seed=42, host_count=24)
        store.reset()
        store.upsert_hosts(hosts)
        st.success(f"Seeded {len(hosts)} hosts.")

    v = validate_ansible_bundle("automation/ansible")
    st.subheader("Ansible Bundle Status")
    st.write(
        f"Tasks: {v.role_tasks_count} | Controls: {v.controls_declared} "
        f"| Valid: {v.is_valid_ansible_bundle}"
    )

hosts = store.list_hosts()
if not hosts:
    st.info("Click 'Seed 24 Sandbox Linux Hosts' in the sidebar to begin.")
else:
    check_only = st.checkbox("Ansible --check mode (Dry Run)", value=True)
    approve_prod = st.checkbox("Approve Production Remediation", value=False)
    if st.button("Execute Ansible Hardening Playbook"):
        res = execute_ansible_playbook_locally(
            store,
            AnsiblePlayRequest(
                run_id="UI-CONVERGE", check_mode=check_only, prod_change_approved=approve_prod
            ),
        )
        st.write(
            {
                "drifts_detected": res.total_drifts_detected,
                "changed_tasks": res.total_changed_tasks,
                "service_restarts": res.total_service_restarts,
            }
        )
        st.dataframe(pd.DataFrame([o.model_dump() for o in res.outcomes]))

    st.subheader("Hash-Chained Audit Log")
    st.dataframe(pd.DataFrame(store.list_audit_events(limit=25)))

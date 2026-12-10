# Career & Interview Preparation — InfraWeaver

## ATS-Friendly Resume Bullet Points

- Engineered **InfraWeaver**, an infrastructure configuration drift auditing and remediation platform built with **Ansible** (`playbooks`, `roles`, `handlers`, `inventories`), Python 3.12, FastAPI, and SQLite WAL, achieving **100% idempotency** (`0` changed tasks and `0` unnecessary service restarts on Pass 2 vs. **300** naive script restarts across 60 hosts).
- Implemented declarative YAML security hardening baseline evaluation (`sshd`, `ufw`, `sysctl`, `TLS 1.3`, `auditd`), dry-run `--check` reporting, handler deduplication, and production change-approval gates (`BLOCKED_PROD_APPROVAL`).
- Built transient SSH retry recovery, constant-time `X-API-Key` endpoint protection, and SHA-256 tamper-evident audit chains verified via Pytest (`88%` overall coverage, `100%` on runner & API).

## 20 Technical Interview Questions & Answers

1. **Why does idempotency matter so much in configuration management?** Re-running playbooks on already-compliant hosts must produce zero configuration edits and zero daemon restarts so continuous compliance cron jobs don't cause rolling downtime.
2. **How do Ansible handlers avoid redundant daemon reloads?** Both `tls_min_version` and `nginx_server_tokens` notify `Reload nginx`, which is deduplicated cleanly so `nginx` reloads once at play end rather than twice per task.
3. **Why implement a `--check` dry-run mode?** Lets SREs audit drift blast radius (`75` drifts) with guaranteed `0` host mutations or restarts prior to change-window execution.
4. **How are production environments protected from risky mid-day patching?** `env_tier == "prod"` blocks automatic convergence (`BLOCKED_PROD_APPROVAL`) unless `prod_change_approved=True`.
5. **Why choose Ansible over Puppet/Chef agents?** Ansible runs agentlessly over SSH with human-readable YAML tasks, making GitOps security audits and CI bundle checks lightweight.
6. **What validates the Ansible bundle locally without running SSH?** `validate_ansible_bundle` parses `hosts.yml`, `drift_audit_and_remediate.yml`, `roles/baseline_hardening/tasks/main.yml`, `handlers/main.yml`, and `baseline_hardening.yml` checking cross-structure completeness.
7. **How is transient SSH flakiness modeled and tested?** `inject_ssh_faults` forces simulated SSH failures handled via bounded exponential retries logging `ANSIBLE_SSH_RETRY` audit events before succeeding cleanly.
8. **Why store policy controls in YAML rather than Python constants?** Decouples security hardening specs (`sshd_permit_root_login`, `tls_min_version`) so SecOps can PR policy updates without modifying engine code.
9. **How does Pass 2 verify zero drift quantitatively?** After Pass 1 converges all 60 hosts (`75` drifts fixed), Pass 2 evaluates the same fleet in `6.93 ms` total (`Pass 1 + Pass 2`) and logs `0` changed tasks and `0` restarts.
10. **What proves audit log tamper resistance?** SQLite links each `audit_events` hash over `prev_hash`; updating any row fails `verify_audit_chain()` (`False`).
11. **How is FastAPI write access guarded?** `X-API-Key` uses constant-time `hmac.compare_digest`.
12. **How could InfraWeaver extend to OpenSCAP or CIS Linux Benchmarks?** Map CIS rule IDs directly into `policies/baseline_hardening.yml` keys with severity tiers and Ansible `lineinfile`/`sysctl`/`service` modules.
13. **What are trade-offs vs Terraform for drift detection?** Terraform manages cloud infrastructure APIs (VPCs, IAM, RDS), whereas Ansible manages OS-inside configuration (`/etc/ssh/sshd_config`, `ufw`, `sysctl`, daemons).
14. **Why deduplicate handlers with a sorted set?** Guarantees deterministic replay ordering across tests and audit JSON logs.
15. **How are critical vs medium security drifts differentiated?** `sshd_permit_root_login` and `ufw_enabled` carry `CRITICAL` severity, whereas `nginx_server_tokens` carries `MEDIUM` severity.
16. **What happens if SSH retries exhaust?** Host outcome persists cleanly as `FAILED` without crashing convergence of unaffected hosts.
17. **What OS-level limitation applies on Windows?** Ansible control nodes run on POSIX (`ubuntu:24.04` in Docker Compose), so live container SSH runs are unexecuted locally while YAML validation and local convergence run natively.
18. **Why include both `CHECK_MODE_DRIFT` and `OK_COMPLIANT` statuses?** Clearly distinguishes compliant zero-drift hosts from un-mutated dry-run findings in operator dashboards.
19. **Could `ansible-lint` plug into `docs/ci_workflow.yml` cleanly?** Yes—adding `ansible-lint automation/ansible` on the Ubuntu GitHub runner complements our custom schema validator.
20. **How does the Streamlit UI support change review workflows?** Operators toggle `--check` mode first, inspect exact drifted controls per host, and only then check production approval to converge.

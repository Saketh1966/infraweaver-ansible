# Architecture — InfraWeaver

```mermaid
flowchart TB
    ANS["Ansible Bundle\n(ansible.cfg + playbook + role tasks + handlers + YAML policy)"]
    API["FastAPI Gateway (X-API-Key Protected)"]
    DRF["Declarative Drift & Idempotent Convergence Engine"]
    DB[("SQLite WAL Host State Ledger & SHA-256 Audit Chain")]

    ANS --> API --> DRF --> DB
```

- **Handler Deduplication:** If two drifted controls on the same web host both trigger `Reload nginx` (`tls_min_version` + `nginx_server_tokens`), `handlers_fired` deduplicates via a sorted set so `nginx` reloads once cleanly.

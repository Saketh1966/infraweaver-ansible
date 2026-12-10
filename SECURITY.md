# Security & Operational Safety Controls — InfraWeaver

| Control | Implementation | Verification Status |
| :--- | :--- | :--- |
| API Key Protection | `X-API-Key` verified with `hmac.compare_digest` on `/seed` & `/ansible/converge` | Verified (`401` on unauthorized `/seed`) |
| Production Approval Guard | `env_tier == "prod"` blocks automated remediation when `prod_change_approved=False` | Verified in `test_check_mode_prod_gate_retry_and_idempotency` |
| Isolated Sandbox Inventory | Targets synthetic host objects & `127.0.0.1` isolated Docker sandbox node | Audited |
| Tamper-Evident Audit | Linked SHA-256 hash chain fails immediately upon unauthorized SQL mutation | Verified |

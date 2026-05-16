# Security Model

QuackGate protects the HTTP edge in front of DuckDB Quack and installs a Quack-native SQL policy pack inside the DuckDB server session.

## Protects

- TLS termination when `tls.enabled=true`.
- Global source IP allowlist.
- Per-IP in-memory rate limiting.
- Quack-native static token authentication with SHA-256 token hashes in rendered SQL.
- Quack-native global query policy through `quack_authorization_function`.
- Gateway-level JSONL audit without request bodies, SQL text, or secrets.

## Does Not Protect in v0.1.0

- Stolen tokens used from allowed IPs.
- Immediate revocation of already established Quack sessions after token expiration or config changes.
- Per-user or per-role query authorization.
- Query-level user audit correlation.
- Malicious admin SQL.
- Data exfiltration through allowed `SELECT`.
- Object/table-level permissions.
- Quack protocol changes outside documented hooks.

## Recommended Deployment

- Bind DuckDB Quack to localhost or a private network.
- Expose QuackGate publicly with TLS.
- Store token files in Kubernetes Secrets or restricted local files.
- Rotate tokens regularly.
- Enable DuckDB Quack logs for query investigation.

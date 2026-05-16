# Quack Policy

The implementation was checked against the official DuckDB Quack docs on 2026-05-14:

- https://duckdb.org/docs/current/quack/overview
- https://duckdb.org/docs/current/quack/security
- https://duckdb.org/docs/current/quack/reference

The relevant contract is:

- Quack uses HTTP/HTTPS and posts transport messages to `/quack`.
- Request and response bodies use `application/duckdb` serialization.
- `quack_authentication_function` has signature `(sid, client_token, server_token) -> BOOLEAN`.
- `quack_authorization_function` has signature `(sid, query) -> BOOLEAN`.
- The authorization hook receives the full SQL query.

QuackGate does not parse `application/duckdb` in Go. Static token auth and query policy are rendered as DuckDB SQL macros and installed with `SET GLOBAL`.

`policy.mode=audit_only` always allows queries. Query-level would-deny audit requires a future DuckDB extension or a future official hook that supports side-effect logging.

# JWT/OIDC Roadmap

JWT/OIDC is not part of the required `v0.1.0` path for standard DuckDB Quack clients.

The regular Quack client sends a Quack token through the protocol, and QuackGate does not parse the `application/duckdb` body. Proper JWT/OIDC support should be implemented through a DuckDB extension or future official Quack hook support that can validate credentials server-side.

Future work:

- experimental HTTP-header JWT mode for custom clients;
- OIDC discovery and JWKS caching;
- group and role mapping;
- integration with `quackgate-duckdb-extension` for user-correlated authorization.

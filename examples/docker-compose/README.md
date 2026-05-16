# Docker Compose Example

The repository root `docker-compose.yaml` starts QuackGate with a mock HTTP upstream that accepts `/quack` requests. It is meant for gateway demos and CI-friendly smoke testing.

For real DuckDB Quack, run DuckDB separately, apply `quackgate policy render`, and point `upstream.url` at the Quack HTTP URL.

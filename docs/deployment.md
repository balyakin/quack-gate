# Deployment

## Local

```bash
quackgate init --yes --force
quackgate policy render --config quackgate.yaml > quackgate_policy.sql
quackgate serve --config quackgate.yaml
```

Run the rendered SQL in the DuckDB session that starts Quack.

## Docker

```bash
docker build -t quackgate:local .
docker compose up --build
```

The default compose file uses a mock upstream for gateway demos. For real DuckDB Quack, run DuckDB separately and set `upstream.url`.

## Kubernetes

Use `examples/k8s` as a minimal starting point. Keep static tokens in a Secret-backed token file and expose QuackGate through an Ingress or load balancer with TLS.

# Operating the gateway

Health, metrics, traces, logs, errors and shutdown. Everything here is on by
default except OpenTelemetry export, which needs an extra package.

## Health states

`gateway://status` (an MCP resource), `/readyz` and the `mcp_gateway_guard_health`
metric report one of:

| State | Meaning | `/readyz` |
| --- | --- | --- |
| `starting` | connecting to the downstream servers | 503 |
| `healthy` | every server connected, audit log writable | 200 |
| `degraded` | still serving, but a server is reconnecting or failed, a tool is blocked for a changed definition, or the last policy reload was rejected | 200 |
| `unhealthy` | nothing can run: the audit log cannot be written, or every server was given up | 503 |
| `draining` | shutting down; new calls are refused | 503 |

The status resource also lists the reasons, and for each server: `state`,
`failures` (attempts failed in a row), `max_attempts`, `retry_in_seconds`
(while in `backoff`), `restarts`, `state_since`, `last_error`, `last_error_at`.
Every state change is also an audit entry:

```json
{"event": "downstream.state", "server": "sqlite", "state": "backoff",
 "reason": "server closed the connection", "failures": 2, "max_attempts": 5,
 "retry_in_s": 1.0}
```

A server in `failed` is not retried again; restart the gateway after fixing it.

## HTTP endpoints (Streamable HTTP mode)

| Path | Auth | Answer |
| --- | --- | --- |
| `GET /livez` | none | 200 `{"status": "<state>"}` while the process serves requests |
| `GET /readyz` | none | 200 when `healthy`/`degraded`, else 503 |
| `GET /metrics` | bearer token (`telemetry.prometheus.require_auth`) | Prometheus text format |
| `/mcp` | bearer token | MCP |

The probes return the state only, no names or reasons. On a loopback bind the
`Host` header is checked on all of them (DNS rebinding). Kubernetes:

```yaml
livenessProbe:  {httpGet: {path: /livez, port: 8080}}
readinessProbe: {httpGet: {path: /readyz, port: 8080}}
```

Prometheus:

```yaml
scrape_configs:
  - job_name: mcp-gateway-guard
    authorization: {credentials_file: /etc/prometheus/mcp-gateway-guard-token}
    static_configs: [{targets: ["127.0.0.1:8080"]}]
```

Metrics (all prefixed `mcp_gateway_guard_`): `info{version,run_id}`, `health{state}`,
`tool_calls_total{server,decision,status}`, `denials_by_rule_total{rule}`,
`tool_call_duration_seconds` (histogram), `searches_total`,
`downstream_up{server}`, `downstream_state{server,state}`,
`downstream_tools{server}`, `downstream_restarts_total{server}`,
`downstream_failures{server}`, `downstream_retry_in_seconds{server}`,
`visible_tools`, `blocked_changed_tools`, `pending_approvals`,
`policy_version{mode}`, `search_semantic`, `audit_writable`. Labels are bounded:
server names come from gateway.yaml, never from a tool name an agent typed.

## OpenTelemetry (optional)

```bash
pip install 'mcp-gateway-guard[otel]'       # or: uvx --from 'mcp-gateway-guard[otel]' mcp-gateway-guard
```

```yaml
telemetry:
  otel:
    enabled: true
    endpoint: http://localhost:4318     # OTLP/HTTP; default: OTEL_EXPORTER_OTLP_* env
    service_name: mcp-gateway-guard
    metric_interval_seconds: 30
  prometheus:
    enabled: true                       # /metrics in HTTP mode
    require_auth: true
```

Enabling it without the extra is a configuration error (`--check` says how to
install it). Spans: `mcp_gateway_guard.search_tools`, `mcp_gateway_guard.call_tool` and children
`mcp_gateway_guard.approval`, `mcp_gateway_guard.downstream.call`, plus the MCP SDK's own spans. W3C trace
context travels in `_meta`, so an agent's trace continues through the gateway
to the downstream servers. Metrics: `mcp_gateway_guard.tool_calls`, `mcp_gateway_guard.tool_call.duration`,
`mcp_gateway_guard.searches`, `mcp_gateway_guard.search.duration`, `mcp_gateway_guard.health`, `mcp_gateway_guard.downstream.up`,
`mcp_gateway_guard.downstream.failures`, `mcp_gateway_guard.downstream.restarts`, `mcp_gateway_guard.approvals.pending`.

Never exported: arguments, results, approval answers, secrets. A span carries
`mcp_gateway_guard.correlation_id`, and each `call` audit entry carries its `trace_id`.

## Logs

stderr only (stdout is the MCP channel). `--log-format json` or
`MCP_GATEWAY_LOG_FORMAT=json` gives one object per line:

```json
{"ts": "2026-11-11T10:00:00.123+00:00", "level": "WARNING", "logger": "mcp_gateway.downstream",
 "message": "sqlite: server closed the connection; restarting in 1.0s (attempt 2/5)",
 "run_id": "3f2a9c1b7d04", "correlation_id": "9b1e...", "trace_id": "..."}
```

Configured secrets are masked in every field. `run_id` identifies the process
and also appears in `gateway.start` / `gateway.stop` audit entries and status.

## Errors

A refused or failed call is an MCP tool error. Its text ends with
`(mcp-gateway error <code>; correlation id: <id>)` and its `_meta` holds:

```json
{"mcp-gateway/error": {"code": "unavailable", "retryable": true, "correlation_id": "9b1e..."}}
```

Codes: `denied`, `not_found`, `invalid_arguments`, `too_large`,
`blocked_changed_definition`, `approval_rejected`, `approval_timeout`,
`approval_unavailable`, `approval_stale`, `result_blocked`, `unavailable`,
`timeout`, `downstream_error`, `audit_unavailable`, `dry_run`, `shutting_down`,
`internal_error`. Only `unavailable` and `shutting_down` are retryable
(`timeout` is not: the call may have run). Grep the audit log for the
correlation id to see the whole call.

Machine-readable command output: `mcp-gateway-guard --check --json`,
`mcp-gateway-guard --list-tools --json`, `mcp-gateway-guard doctor --json`, `mcp-gateway-guard audit verify --json`.
A failure prints `{"ok": false, "error": {"code": "config_invalid", "message": ...,
"source": ..., "problems": [...], "run_id": ...}}`. Exit status: 0 ok, 1
unhealthy / check failed, 2 configuration error, 3 startup failed.

## Shutdown

SIGTERM, SIGINT (Ctrl+C) or SIGBREAK starts a drain: new calls get
`shutting_down`, `/readyz` turns 503, and running calls get
`serve.shutdown_grace_seconds` (default 10) to finish. Then the downstream
servers are stopped, telemetry is flushed and `gateway.stop` is audited with
the reason (a call cut off by the deadline is audited as `cancelled`). A second
signal skips the wait. `docker stop` sends SIGTERM, so give it at least the
grace period: `docker stop --time 20`.

## Kubernetes

A Helm chart lives in `deploy/helm/mcp-gateway-guard`. It runs the image
`release.yml` publishes (`ghcr.io/vinayak533/mcp-gateway-guard`, tags
`{{version}}` such as `0.1.0` and `{{major}}.{{minor}}` such as `0.1`) in
Streamable HTTP mode behind a ClusterIP Service on port 8080.

```bash
kubectl create secret generic gw-token --from-literal=token="$(openssl rand -hex 24)"
helm install gw deploy/helm/mcp-gateway-guard --set auth.existingSecret=gw-token
kubectl port-forward svc/gw-mcp-gateway-guard 8080:8080   # then http://127.0.0.1:8080/mcp
```

| Value | Default | What it does |
| --- | --- | --- |
| `image.repository`, `image.tag` | `ghcr.io/vinayak533/mcp-gateway-guard`, `0.1.0` | the image; `latest` is refused. Set `image.digest` (`sha256:...`) to pin the exact image |
| `auth.existingSecret`, `auth.existingSecretKey` | | a Secret you manage holding the bearer token clients send (recommended) |
| `auth.token` | | or a token for the chart to store in a Secret it creates. Exactly one of the two is required: without a token the chart does not render, since the gateway refuses remote clients without one |
| `config.gateway`, `config.policies` | the files in `config/` | `gateway.yaml` and `policies.yaml`, mounted read-only at `/app/config`; a change restarts the pod. `config.existingConfigMap` uses your own ConfigMap instead |
| `persistence.*` | on, 1Gi, `ReadWriteOnce` | a PersistentVolumeClaim for `/app/logs`, where the audit log is written |
| `extraContainers`, `extraVolumes`, `extraVolumeMounts` | | sidecars, such as a log shipper that tails `/app/logs/audit.jsonl` (mount the `logs` volume) |
| `resources` | requests 100m / 768Mi, limit 1536Mi | starting values; the search model takes most of the memory |
| `probes.*` | | startup and liveness on `/livez`, readiness on `/readyz` (503 until the downstream servers are connected) |

What the chart fixes rather than offers:

- **One replica, `Recreate`.** Approvals, rate limits and the audit log live
  in one process and the log volume is `ReadWriteOnce`, so two pods never run
  at once.
- **Locked-down pod.** Non-root (uid 10001, the image's user), read-only root
  filesystem, every capability dropped, no privilege escalation, the
  `RuntimeDefault` seccomp profile, and `automountServiceAccountToken: false`
  (the gateway never talks to the Kubernetes API). The values schema refuses
  values that loosen these. Writable folders are `emptyDir`s: `/app/.cache`
  (the example servers' data), `/home/gateway` (the gateway's state and cache
  folders) and `/tmp`.
- **Plain HTTP inside the cluster.** Put TLS in front (an Ingress or a mesh)
  before anything outside the cluster connects.

Downstream servers run inside the gateway's container, so a `stdio` server
needs its command in the image: build your own image `FROM` this one, or point
the gateway at HTTP servers. CI (`.github/workflows/helm.yml`) lints the chart,
validates the rendered manifests with kubeconform, checks the values it must
refuse, and installs it in a kind cluster with an image built from the commit,
then waits for `/readyz`, calls `search_tools` with the token and checks the
audit log landed on the volume.

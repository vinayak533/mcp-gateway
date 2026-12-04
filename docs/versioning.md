# Versioning policy

mcp-gateway-guard follows [Semantic Versioning 2.0.0](https://semver.org/). Every
change is recorded in [CHANGELOG.md](../CHANGELOG.md)
([Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format).

## What the version covers (the public interface)

1. **The agent-facing MCP surface**: the `search_tools` and `call_tool` tools,
   their parameters and result shapes, the `gateway://status` resource, and the
   error codes in `_meta["mcp-gateway/error"]`.
2. **Configuration**: the `gateway.yaml` and `policies.yaml` schemas (both carry
   `version: 1`), `MCP_GATEWAY_*` variables and `MCP_GATEWAY__` overrides.
3. **The CLI**: commands, flags, exit statuses (0/1/2/3), and the JSON output of
   `--check --json`, `--list-tools --json`, `doctor --json` (`"schema": 1`) and
   `audit verify --json`.
4. **The audit log**: entry fields and the hash chain format.
5. **Operations**: the `/livez`, `/readyz` and `/metrics` endpoints, metric and
   span names and labels, and the JSON log fields.
6. **Policy semantics**: a call allowed by version X.Y is not silently denied by
   X.Y+1 and vice versa, except as a security fix (below).

Not covered: Python imports from `mcp_gateway` (it is an application, not a
library), the text of human-readable messages, log text, and the `doctor`
checks' wording.

## How versions move

| Change | 1.x and later | 0.x (now) |
| --- | --- | --- |
| Breaking change to the interface above | major | minor (`0.1` -> `0.2`) |
| New feature, new field, new error code, new metric | minor | minor |
| Bug fix, security fix, dependency update | patch | patch |

Rules:

- **Additive is not breaking.** New JSON fields, error codes, metrics, audit
  fields and config keys (with defaults that keep the old behaviour) can arrive
  in any minor release. Consumers must ignore fields they do not know.
- **Breaking changes are announced** under "Changed" with **breaking** in the
  changelog, with the fix. When a config schema version changes,
  `mcp-gateway-guard migrate` converts old files, and the old version keeps loading with
  a warning for at least one minor release.
- **Security fixes may tighten behaviour in a patch release.** If a policy
  allowed something it was meant to deny, a patch can deny it. This is the one
  exception to rule 6, and the changelog says so under "Security".
- **Deprecations** are listed under "Deprecated", keep working for at least one
  minor release, and log a warning when used.
- Pre-releases are tagged `vX.Y.ZaN`, `bN` or `rcN` and published as such.

## Supported versions

Only the latest minor release gets fixes while the project is 0.x
(see [SECURITY.md](../SECURITY.md)).

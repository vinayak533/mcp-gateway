# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes (alpha: fixes land on the latest release only) |
| < 0.1 | no |

## What the gateway does and does not protect

Read [docs/threat-model.md](docs/threat-model.md) and
[docs/limitations.md](docs/limitations.md) before relying on it. In short: it
is a default-deny firewall, approval step and audit log in front of MCP
servers; it is **one layer**, and the servers behind it should still run with
least privilege (for example, a read-only database role).

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

1. Report privately through GitHub's **Security, Report a vulnerability**
   (private security advisories) on this repository.
2. Include: the version or commit, your `gateway.yaml` / `policies.yaml` (with
   secrets removed), the tool call or input that gets through, what you
   expected the gateway to do, and what it did.
3. You will get an acknowledgement within **5 working days** and an assessment
   within **14 days**. Fixes are developed privately, released, and then
   disclosed in the advisory and `CHANGELOG.md`, crediting you unless you ask
   otherwise.

Especially welcome: policy bypasses (SQL, paths, arguments, rate limits),
ways to run a call without an audit entry, ways to approve a call the person
did not see, secret leaks into logs, and fail-open behaviour on errors.

Bypass reports become permanent regression tests in `tests/test_policy.py` or
`tests/test_server.py`.

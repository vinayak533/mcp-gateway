# How it compares

Other projects also sit between an agent and its MCP servers. This page says
what each one does, from its own repository and docs, and when to choose it
instead of this gateway.

Checked on **2026-12-05**. Projects change quickly: follow the links before
relying on a cell. Every cell links to its source. **unknown** means the
project's own README and docs (the linked page) do not say. It does not mean
the feature is missing. A correction with a link is welcome: open an issue or
a pull request.

## The table

Columns:

- **LLM in allow/deny:** does a language or ML model take part in deciding
  whether a call runs? *optional* means a feature you can turn on, such as a
  guardrail that calls a model or a hosted moderation service.
- **Per-call approval:** can a person approve or deny one specific tool call
  before it runs?
- **Audit:** is each tool call recorded, and is the record tamper-evident?
- **Tool search:** can the agent search the tool catalog instead of being
  given every tool?

| Project | What it does | License | LLM in allow/deny | Per-call approval | Audit | Tool search |
| --- | --- | --- | --- | --- | --- | --- |
| **mcp-gateway-guard** (this project) | [Local gateway: tool search, default-deny policy, approvals, audit log][self-readme] | [MIT][self-license] | [no][self-readme] | [yes: in the client (elicitation), a terminal, or a localhost page][self-approval] | [yes: hash-chained JSON lines, `audit verify`; truncation of the newest entries is not detected without a saved hash][self-audit] | [yes: `search_tools`, local embeddings with keyword fallback][self-search] |
| [Docker MCP Gateway][docker-repo] | [Runs MCP servers as containers behind one proxy; manages configuration, credentials and access][docker-docs] | [MIT][docker-license] | [unknown][docker-releases] | [unknown][docker-repo] | [call logging (`--log-calls`); tamper evidence not documented][docker-gw-doc] | [dynamic tool discovery; whether it narrows the agent's list: unknown][docker-repo] |
| [agentgateway][agw-repo] | [Proxy for MCP and A2A traffic with security, observability and governance][agw-repo] | [Apache-2.0][agw-repo] | [optional: guardrails can call OpenAI moderation, AWS Bedrock Guardrails, Google Model Armor][agw-repo] | [unknown][agw-repo] | [OpenTelemetry logs and traces, access logs of upstream calls; tamper evidence not documented][agw-releases] | [unknown][agw-repo] |
| [ToolHive][th-repo] | [Runs and manages MCP servers, isolated in containers][th-repo] | [Apache-2.0][th-repo] | [no: Cedar policies][th-authz] | [unknown; elicitation is denied by default][th-authz] | [yes: audit log and OpenTelemetry; tamper evidence not documented][th-repo] | [yes: MCP Optimizer, semantic tool search][th-repo] |
| [Obot][obot-repo] | [Platform to manage and govern MCP servers for an organization: gateway, registry, access control][obot-repo] | [MIT; enterprise features unlocked by a license key][obot-repo] | [optional: "LLM Judge Policy" guardrail][obot-guardrails] | [unknown: filters accept, reject or mutate][obot-filters] | [yes: per-call audit records in a database, 90-day default retention, export; tamper evidence not documented][obot-audit] | [yes: "Tool search", off by default][obot-toolsearch] |
| [IBM ContextForge][cf-repo] | [Registry and proxy that federates MCP, A2A and REST/gRPC APIs][cf-repo] | [Apache-2.0][cf-license] | [optional: LLM Guard and content-moderation plugins][cf-plugins] | [unknown][cf-plugins] | [change history of tools and servers in the database; tool-call telemetry through an optional OpenTelemetry plugin; tamper evidence not documented][cf-metadata] | [unknown][cf-docs] |
| [Microsoft MCP Gateway][ms-repo] | [Reverse proxy and management layer for MCP servers on Kubernetes][ms-repo] | [MIT][ms-license] | [no: Entra ID app roles][ms-docs] | [unknown][ms-repo] | [unknown: telemetry is described, an audit log is not][ms-repo] | [unknown: routes by tool name][ms-repo] |
| [Lasso MCP Gateway][lasso-repo] | [Plugin-based gateway that sanitizes requests and responses and scans servers before loading them][lasso-repo] | [MIT][lasso-license] | [optional: the `lasso` plugin sends content to Lasso's API; how that API decides: unknown][lasso-repo] | [unknown][lasso-repo] | [tracing plugin (`xetrack`) to log files and SQLite/DuckDB; tamper evidence not documented][lasso-repo] | [no: all proxied tools are exposed directly since v1.0.0][lasso-releases] |
| [MCP Guardian][mg-repo] | [Desktop app to watch and control an assistant's MCP activity][mg-repo] | [Apache-2.0][mg-license] | [no: decisions are manual; automated scans "coming soon"][mg-repo] | [yes: "Message Approvals"][mg-repo] | [yes: "Message Logging"; storage and tamper evidence unknown][mg-repo] | [unknown][mg-repo] |

The policy model behind each "allow" differs a lot, and the table cannot show
it:

| Project | How allow/deny is written | Source |
| --- | --- | --- |
| mcp-gateway-guard | YAML rules per tool, default deny: SQL statement allowlists parsed per dialect, path sandboxes, argument limits, rate limits | [docs/policies.md][self-policies] |
| Docker MCP Gateway | per-profile tool allowlists (`--enable` / `--disable`) | [README][docker-repo] |
| agentgateway | RBAC with CEL expressions; JWT, API key and OAuth authentication | [README][agw-repo] |
| ToolHive | Cedar policies over tools, prompts and resources, with groups from JWT claims | [authorization reference][th-authz] |
| Obot | roles, access policies and profiles; filters with CEL conditions | [access control][obot-access] |
| IBM ContextForge | RBAC on JWT team claims, plus OPA (Rego) and Cedar plugins | [RBAC how-to][cf-rbac] |
| Microsoft MCP Gateway | Entra ID app roles per adapter, plus a gateway secret | [docs][ms-docs] |
| Lasso MCP Gateway | guardrail plugins on requests and responses; a reputation threshold for servers | [plugins README][lasso-plugins] |
| MCP Guardian | a person approves or denies each message; no rules language | [README][mg-repo] |

Not in the table:

- **MetaMCP** ([repo][metamcp-repo]) aggregates MCP servers into one endpoint
  with middleware. Its repository was archived on 2026-11-12.
- **Snyk Agent Scan**, formerly Invariant Labs' `mcp-scan`
  ([repo][agentscan-repo]), scans agent configurations and MCP servers for
  injection and vulnerabilities. Early versions had a proxy mode
  ([changelog][agentscan-changelog]); the current CLI has none
  ([CLI reference][agentscan-cli]), so it is a scanner, not a gateway. It
  pairs well with any gateway: scan a server before you put it behind one.

## Choose another project when...

Each alternative is the better choice in some situations. These are the ones
their own docs support.

**Docker MCP Gateway.** You already use Docker, and you want each MCP server
in its own container, from Docker's catalog, with Docker managing the
credentials. This gateway does not isolate the servers it starts: its
[limitations][self-limitations] ask you to give each server the least privilege
it needs, because a hostile server is contained only by what you give it.

**agentgateway.** You need a production proxy for a team or a platform: MCP
and A2A in one place, JWT/OAuth authentication, RBAC written in CEL,
OpenTelemetry. This gateway has one bearer token over HTTP, so everyone who
holds it is the same principal ([limitations][self-limitations]).

**ToolHive.** You want servers isolated in containers *and* identity-aware
policies (Cedar, groups from your identity provider), with semantic tool search
included (MCP Optimizer). That combination is not available here: no
container isolation and no per-user identity.

**Obot.** You are rolling MCP out across an organization: users signed in
through your identity provider, roles, a server registry, audit records with retention and export to S3, and
tool search. It can also add an LLM-judge guardrail as an extra screen. This
gateway is built for one person's machine.

**IBM ContextForge.** You want one registry and proxy for MCP servers, A2A
agents and REST or gRPC APIs, with an admin UI, RBAC and OPA or Cedar policy
plugins.

**Microsoft MCP Gateway.** Your MCP servers run on Kubernetes and your users
are in Entra ID, and you need routing and lifecycle management at scale.

**Lasso MCP Gateway.** You mainly want content sanitization: masking personal
data (Presidio) or Lasso's hosted guardrails on requests and responses, plus a
reputation check of servers before they load.

**MCP Guardian.** You want to approve every call by hand in a desktop app and
write no rules at all. Note that its last release was v0.6.0 in April 2025 and
it has had no commits since ([releases][mg-releases]).

## When this gateway fits

- One developer or a small team on their own machines, with Claude Code,
  Claude Desktop, Cursor or a similar client.
- Rules about *arguments*, not just tool names: a SQL tool that may run only
  `SELECT`, a file tool confined to one folder with `.env` and keys refused
  inside it ([docs/policies.md][self-policies]).
- Decisions that are deterministic and testable: `policy explain` and
  `policy test`, with no model in the decision ([docs/policies.md][self-policies]).
- Approvals inside the agent's own UI, and an audit log whose hash chain
  `audit verify` checks.
- Hundreds of tools behind two, found by local search with no API calls
  ([docs/search-eval.md][self-search]).

What it does not do is listed in [limitations.md][self-limitations].

<!-- Sources. Checked 2026-12-05. -->
[self-readme]: ../README.md
[self-license]: ../LICENSE
[self-approval]: configuration.md#approval
[self-audit]: configuration.md#audit
[self-search]: search-eval.md
[self-policies]: policies.md
[self-limitations]: limitations.md#security

[docker-repo]: https://github.com/docker/mcp-gateway
[docker-docs]: https://docs.docker.com/ai/mcp-gateway/
[docker-license]: https://github.com/docker/mcp-gateway/blob/main/LICENSE
[docker-releases]: https://github.com/docker/mcp-gateway/releases
[docker-gw-doc]: https://github.com/docker/mcp-gateway/blob/main/docs/mcp-gateway.md

[agw-repo]: https://github.com/agentgateway/agentgateway
[agw-releases]: https://github.com/agentgateway/agentgateway/releases

[th-repo]: https://github.com/stacklok/toolhive
[th-authz]: https://docs.stacklok.com/toolhive/reference/authz-policy-reference

[obot-repo]: https://github.com/obot-platform/obot
[obot-guardrails]: https://docs.obot.ai/functionality/guardrails/
[obot-filters]: https://docs.obot.ai/functionality/filters/
[obot-audit]: https://docs.obot.ai/security/audit-data/
[obot-toolsearch]: https://docs.obot.ai/mcp-gateway/server-types/#tool-search
[obot-access]: https://docs.obot.ai/mcp-gateway/access/

[cf-repo]: https://github.com/IBM/mcp-context-forge
[cf-license]: https://github.com/IBM/mcp-context-forge/blob/main/LICENSE
[cf-docs]: https://ibm.github.io/mcp-context-forge/latest/
[cf-plugins]: https://ibm.github.io/mcp-context-forge/latest/using/plugins/plugins/
[cf-metadata]: https://ibm.github.io/mcp-context-forge/latest/manage/metadata-tracking/
[cf-rbac]: https://ibm.github.io/mcp-context-forge/latest/howto/rbac-tool-authorization/

[ms-repo]: https://github.com/microsoft/mcp-gateway
[ms-license]: https://github.com/microsoft/mcp-gateway/blob/main/LICENSE
[ms-docs]: https://microsoft.github.io/mcp-gateway/

[lasso-repo]: https://github.com/lasso-security/mcp-gateway
[lasso-license]: https://github.com/lasso-security/mcp-gateway/blob/main/LICENSE
[lasso-releases]: https://github.com/lasso-security/mcp-gateway/releases
[lasso-plugins]: https://github.com/lasso-security/mcp-gateway/blob/main/mcp_gateway/plugins/README.md

[mg-repo]: https://github.com/eqtylab/mcp-guardian
[mg-license]: https://github.com/eqtylab/mcp-guardian/blob/main/LICENSE
[mg-releases]: https://github.com/eqtylab/mcp-guardian/releases

[metamcp-repo]: https://github.com/metatool-ai/metamcp
[agentscan-repo]: https://github.com/snyk/agent-scan
[agentscan-changelog]: https://github.com/snyk/agent-scan/blob/main/CHANGELOG.md
[agentscan-cli]: https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md

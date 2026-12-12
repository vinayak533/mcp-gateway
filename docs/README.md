# Docs

Start with **Using the gateway**. The other sections are for people who want to
check how safe it is, see the measurements, or work on the project.

## Using the gateway

| Document | What it covers |
| --- | --- |
| [setup.md](setup.md) | installing, `init`, `install`, `undo`, `doctor`, and troubleshooting |
| [agents.md](agents.md) | connecting Claude Code, Claude Desktop, LangGraph, other agents, and HTTP clients |
| [configuration.md](configuration.md) | every setting in `gateway.yaml`, environment variables, audit entry fields |
| [policies.md](policies.md) | how allow/deny decisions are made, the rule reference, recipes, testing a policy |
| [operations.md](operations.md) | running it: health checks, `/livez` `/readyz` `/metrics`, OpenTelemetry, logs, error codes |

## Security and trust

| Document | What it covers |
| --- | --- |
| [threat-model.md](threat-model.md) | what is protected, from whom, and how, with the test behind each defense |
| [limitations.md](limitations.md) | an honest list of what the gateway does not do |
| [comparison.md](comparison.md) | other MCP gateways, with a source for every claim, and when to choose one instead |
| [testing.md](testing.md) | how the firewall is proven: property tests, fuzzers, bypass corpus, mutation testing |

## Measurements

| Document | What it covers |
| --- | --- |
| [agent-trial.md](agent-trial.md) | 20 everyday requests through a real Claude Code agent |
| [search-eval.md](search-eval.md) | generated: how often tool search finds the right tool, at 50 / 200 / 1,000 tools |
| [benchmarks.md](benchmarks.md) | generated: start-up time, search speed, and the delay the gateway adds to a call |
| [search-at-scale.md](search-at-scale.md) | what was tried to make search accurate among 1,000 tools, and why 90% was not reached |

## How it is built

| Document | What it covers |
| --- | --- |
| [architecture.md](architecture.md) | the parts of the gateway and the path a request takes through them |
| [design/taint.md](design/taint.md) | information-flow labels: stopping secret data from leaving through another tool |
| [design/identity.md](design/identity.md) | telling team members apart over HTTP (OIDC / JWT) |
| [design/team-mode.md](design/team-mode.md) | letting named admins approve calls for a whole team |

## For maintainers

| Document | What it covers |
| --- | --- |
| [versioning.md](versioning.md) | what counts as a breaking change |
| [releasing.md](releasing.md) | how a release is built, signed and published, and how to verify one |
| [demo/README.md](demo/README.md) | the 30-second demo: what it shows and how to record it |

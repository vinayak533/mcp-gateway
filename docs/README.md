# Docs

| Document | What it covers |
| --- | --- |
| [architecture.md](architecture.md) | components, request flow, approvals across protocol versions, concurrency |
| [configuration.md](configuration.md) | every setting in `gateway.yaml`, environment variables, audit entry fields |
| [policies.md](policies.md) | how decisions are made, the rule reference, what SQL/path rules reject, recipes |
| [agents.md](agents.md) | Inspector, Claude Code, Claude Desktop, LangGraph, HTTP, the system prompt, the 20-request trial |
| [operations.md](operations.md) | health states, /livez /readyz /metrics, OpenTelemetry, JSON logs, error codes, graceful shutdown |
| [versioning.md](versioning.md) | the semantic versioning policy: what is public interface, what counts as breaking |
| [releasing.md](releasing.md) | how a release is built, signed and published, and how to verify one |
| [threat-model.md](threat-model.md) | assets, trust boundaries, attackers, threats with mitigations and tests, out of scope |
| [limitations.md](limitations.md) | an honest list of what the gateway does not do |
| [comparison.md](comparison.md) | other MCP gateways and proxies, with a source for every claim, and when to choose one instead |
| [testing.md](testing.md) | how the firewall is proven: property tests, fuzzers, bypass corpus, invariants, mutation testing |
| [search-eval.md](search-eval.md) | generated: tool-search accuracy at 50 / 200 / 1000 tools (semantic, keyword, hybrid), and bge-small vs bge-base |
| [benchmarks.md](benchmarks.md) | generated: cold start, index build, search latency, per-call overhead, policy check cost |
| [search-at-scale.md](search-at-scale.md) | search at 1,000 tools: tool documents, BM25 weights, two-stage search and a reranker, measured on a held-out half; why 90% top-3 was not reached |
| [agent-trial.md](agent-trial.md) | 20 requests through a real Claude Code agent, over stdio and HTTP |
| [design/taint.md](design/taint.md) | design of information-flow labels (taint tracking): sources, scope, checks, the remaining gap |
| [demo/README.md](demo/README.md) | the 30-second demo: what it shows, how to record it (`make demo`), how to run it by hand |

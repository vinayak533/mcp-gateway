# Roadmap: from v0.1.0 to world class

Three phases, each made of tasks that can be handed to Claude Code one at a
time. Every task says what to change, where, and how to know it is done.

## How to run this file

Open Claude Code in this repository and ask for **one task at a time**:

```text
Do task 1.1 from ROADMAP.md. Follow the "Rules for every task" section.
```

When it is done, review the diff, then tick the box here and move on. Do not
ask for a whole phase in one go: each task is meant to be one branch and one
pull request.

Suggested order: all of Phase 1, then 2.1, 2.2, 3.1, 3.2, 2.3, and the rest.

## Rules for every task

These apply to every task below. Paste them along with the task if the agent
does not read this section.

1. **Start from a fresh branch** off `main`, named `roadmap/<task-id>-<short-name>`
   (for example `roadmap/1-1-test-count`).
2. **Keep the security principles**: default deny, fail closed, no language
   model in any allow/deny decision, nothing forwarded after an unexpected error.
   A new feature that cannot keep these is redesigned, not shipped.
3. **Check a file name is free before creating it.** Never overwrite an
   existing file by accident.
4. **Tests first or alongside.** Every behaviour change gets tests in `tests/`.
   Security checks also get cases in `bypass-corpus/` where they fit.
5. **Run the full check before calling it done**:
   - Windows: `.\make.ps1 check`
   - macOS/Linux: `make check`
   - Also run mypy for the other platforms, because some code paths are
     platform-specific: `mypy --platform linux` and `mypy --platform darwin`.
6. **Library APIs:** look up current documentation (Context7 or the official
   docs) before using a library API that the code does not already use. Do not
   rely on memory for option names or defaults.
7. **Claims about other projects** (competitors, MCP servers' tool names) must
   come from their source code or official docs, with a link. Never guess.
8. **Update the docs in the same change**: the relevant file in `docs/`,
   `docs/limitations.md` if a limitation is removed or added, and the
   `[Unreleased]` section of `CHANGELOG.md`.
9. **Do not publish anything** (push tags, release, post, submit to registries)
   unless the owner asks in chat. Tasks marked **Owner** are for a person.

---

## Phase 1: Credibility (1-2 weeks)

Goal: every claim in the README is true, checkable, and easy to see.

### [x] 1.1 Make the test count accurate

The README says "1,700+ automated tests". The repo has 534 `test_` functions;
parametrized and Hypothesis cases may account for the rest. Make the number
provably right.

- Run `pytest --collect-only -q` (all markers, including `model`, `fuzz`, slow
  tests) and record the collected count.
- Update `README.md` ("Tested with real agents" section) and
  `docs/testing.md` with the real number and what it counts
  ("N test cases from M test functions, plus fuzzers and a bypass corpus of K
  cases").
- Add a short "How the count is measured" line with the exact command.

**Done when:** the number in the README equals what the documented command
prints, and the command is written next to it.

### [x] 1.2 Demo recording script

A 30-second demo that a visitor understands without reading.

- Create `docs/demo/demo.tape` for [VHS](https://github.com/charmbracelet/vhs)
  (check the VHS docs for the current tape syntax) that shows, in order:
  1. `mcp-gateway-guard policy explain filesystem.read_text_file path=.env`
     -> DENY
  2. a `sqlite.run_query` with `DROP TABLE notes` -> denied, naming the rule
  3. a write that asks for approval, approved
  4. `mcp-gateway-guard audit verify` -> chain intact
- Use the example servers in `examples/` and a temporary config so it runs on
  a clean machine. Add `docs/demo/README.md` with the command to record it.
- Add a `make demo` / `.\make.ps1 demo` target if VHS is installed, and a
  clear message if it is not.
- **Owner:** record the GIF, put it at `docs/demo/demo.gif`, and add it near
  the top of `README.md`.

**Done when:** the tape runs end to end without manual steps and every
command in it succeeds against the example servers.

### [x] 1.3 "How it compares" page

People will ask "why not X?". Answer first, and honestly.

- Research other MCP gateways, proxies and guardrail tools that exist today.
  For each: what it does, license, whether policy decisions use an LLM,
  approvals, audit, tool search. Cite the source (repo or docs) for every
  cell; write "unknown" rather than guess.
- Write `docs/comparison.md`: a table, then a short "choose X instead when..."
  section for each alternative. Being fair here is what makes it credible.
- Link it from the README documentation table.

**Done when:** every row has a source link, and the page names at least one
case where an alternative is the better choice.

### [x] 1.4 Public bypass challenge

Turn the bypass corpus into a community security test.

- Add a "Bypass challenge" section to `SECURITY.md`: what counts as a bypass
  (a call the policy should deny reaches a downstream server; an approval
  shown for one call runs another; the audit chain is altered undetected),
  what is out of scope (the items in `docs/limitations.md`), how to report,
  and that confirmed bypasses are credited in a `HALL_OF_FAME` section.
- Add `bypass-corpus/CONTRIBUTING.md`: how to add a case to the YAML files
  and run `tests/test_bypass_corpus.py` on it.
- Add a GitHub issue template `.github/ISSUE_TEMPLATE/bypass_case.md` for
  *non-sensitive* corpus additions (sensitive ones go through `SECURITY.md`).

**Done when:** a stranger can add a corpus case and run it by following the
docs alone.

### [x] 1.5 README first screen

- Above the install section: one sentence on the problem, the demo GIF slot
  (from 1.2), and three bullets with the strongest, checkable claims.
- Add a "Status" line: version, what is stable, what is experimental
  (see `docs/versioning.md`).
- Keep it short: a visitor should get the point in 10 seconds.

**Done when:** the first screen of the README (about 40 lines) says what it
is, why it matters, and how to install, with no claim that is not backed
elsewhere in the repo.

### [ ] 1.6 Owner: launch

Not for the agent.

- Commit in small, well-described steps from now on.
- Post on LinkedIn, "Show HN", the MCP community channels, relevant subreddits.
- Submit to awesome-mcp lists and the official MCP server registry.
- Tag 10 `good first issue`s (Phase 3.3 templates are ideal for this).

---

## Phase 2: Close the security and scale gaps (1-3 months)

Each task here removes or narrows a bullet in `docs/limitations.md`.

### [x] 2.1 Information-flow control (taint tracking)

**The signature feature.** Today, "allowed tools can still leak data": an
injected agent can read a secret with one allowed tool and send it out with
another. Track that within a session and stop it.

Step 1, design (stop and show the design before coding):

- Write `docs/design/taint.md`. Proposed shape, to refine:

  ```yaml
  # policies.yaml
  labels:
    secret:
      sources:
        - tool: files.read_text_file
          paths: {argument: path, match: ["**/.env*", "**/*.pem", "**/secrets/**"]}
        - tool: db.run_query
          sql: {tables: [users, payments]}
    external: {}
  rules:
    - tool: slack.post_message
      decision: allow
      labels: [external]
      blocked_after: [secret]        # deny once the session has read a 'secret'
    - tool: fetch.fetch
      decision: require_approval
      approval_after: [secret]       # escalate instead of deny
  ```

- Decide and document: what a "session" is over stdio and over HTTP; whether
  labels expire; how a denial message explains it ("this session read
  .env at 10:42, so outbound tools are blocked"); how `policy explain` and
  `policy test` show it; how it survives policy hot reload (labels live
  outside the engine, like rate-limit counters in `policy/ratelimit.py`).

Step 2, implement:

- Session label store next to the rate limiter (`policy/`), never inside the
  immutable `PolicyEngine`.
- Labels are added only **after** a source call succeeds and is forwarded;
  checks happen in `evaluate()` like any other constraint, so `explain`
  shows them.
- Audit entries record labels added and the label that caused a denial.
- Tests: property tests that no call with a blocking label is ever forwarded;
  bypass-corpus cases (label set by one tool, exfiltration attempted by three
  others; reload mid-session; two sessions do not share labels).

**Done when:** the end-to-end scenario "read `.env`, then post to Slack" is
denied with a message naming the earlier read, and `docs/limitations.md`
describes the narrower remaining gap.

### [x] 2.2 HTTP hardening against slow clients

`docs/limitations.md` records 300 half-open connections staying open. The HTTP
server is uvicorn, configured in `src/mcp_gateway/server.py` (search for
`uvicorn.Config`).

- Look up uvicorn's current options for keep-alive timeouts, connection
  limits and incomplete-request limits. Use what exists; where uvicorn has no
  header-read timeout, add a guard at the ASGI or connection level.
- Expose the values in `gateway.yaml` under `serve:` with safe defaults, and
  document them in `docs/configuration.md`.
- Test: open many half-open connections, assert they are closed within the
  timeout and that `/livez` and real calls keep working.

**Done when:** half-open connections are closed within the configured time,
and the limitation bullet is removed or rewritten.

### [x] 2.3 Multi-user identity over HTTP

Today every holder of the bearer token is the same principal. Companies need
per-person policies and audit.

- Design first (`docs/design/identity.md`): keep the static bearer token as
  the simple mode; add OIDC/JWT validation (issuer, audience, JWKS with
  caching and key rotation, clock skew, required claims).
- The principal (user id, groups) flows into the call context, the session
  key (rate limits, taint labels from 2.1), every audit entry, and approval
  prompts ("alice@example.com wants to run...").
- Policy rules can match principals:
  `principals: {groups: [data-team]}` on a rule; no match falls through to
  default deny.
- Fail closed: an expired, unsigned or unknown-issuer token is a 401, never
  an anonymous principal.
- Tests with locally generated keys and a fake JWKS endpoint; no network.

**Done when:** two users with different groups get different verdicts for
the same call, and both appear by name in the audit log.

### [x] 2.4 Tamper-evident audit beyond the local file

The local hash chain cannot detect the newest entries being cut off or the
whole log rewritten.

- Add `mcp-gateway-guard audit checkpoint`: signs the current chain head
  (Ed25519; key from a file or environment variable, never from the log
  folder) and writes it to a separate location.
- `audit verify --checkpoints DIR` checks the chain against every signed
  checkpoint.
- Optional: a periodic checkpoint inside the running gateway, and export of
  audit entries as OpenTelemetry logs through the existing `telemetry.py`.
- Document the threat it closes, and what still needs off-machine storage.

**Done when:** truncating or rewriting the log after a checkpoint is detected
by `audit verify`, with tests for both.

### [x] 2.5 Stronger injection detection

Detection misses look-alike letters from other alphabets and encodings such as
base64 (see `docs/limitations.md`). The code is in
`src/mcp_gateway/sanitize.py`.

- Fold confusable characters before matching (Unicode TR39 skeletons; check
  for a maintained library before writing tables by hand).
- Decode likely base64/hex segments up to a size limit and scan the decoded
  text too.
- Optional and **flag-only**: a small local classifier model that adds a
  warning. It must never allow or deny anything.
- Grow the corpus in `bypass-corpus/injection.yaml` with each new evasion,
  and measure false positives on normal tool descriptions in `evals/`.

**Done when:** the new evasion cases are flagged, the false-positive rate on
the existing tool catalog is reported in `docs/`, and the limitation bullet
is updated.

Done: TR39 skeletons computed in `confusables.py` from a vendored,
checksummed `confusables.txt` (Unicode 18.0.0), base64/hex decoding two
layers deep within a budget, 24 new corpus cases, false positives in
`docs/testing.md` (0 of 1,135 tool documents). The optional classifier was
not added.

### [x] 2.6 Search that holds up at 1,000 tools

Top-3 accuracy drops from 95.6% (35 tools) to 75.6% (1,000).

- Try, measure, and keep only what wins on `make eval-search` and the
  synthetic look-alike evaluation: two-stage search (pick the server, then
  the tool), a small local cross-encoder reranker on the top 20, and better
  tool documents (parameter descriptions, examples).
- Keep the latency budget: report p50/p95 at 1,000 tools in
  `docs/benchmarks.md`.
- Optional: a multilingual model as a config option, with its own eval.

**Done when:** top-3 accuracy at 1,000 tools is at least 90% with p50
`search_tools` latency under 50 ms on CPU, or the doc explains why not and
what was tried.

Done by the second route: 90% was **not** reached. `docs/search-at-scale.md`
reports each change on a held-out half of the queries (best: 86.4% top-3,
one query above today's 81.8%, within noise) and why; p50 stays at 21 ms.
Nothing was kept. The multilingual option was not tried.

### [ ] 2.7 Stretch: protocol coverage

Only after the tasks above.

- Proxy `roots` and `sampling` with policy rules; sampling requests from a
  downstream server need approval by default (a server asking the client's
  model to do something is an attack surface).
- Approvals and change notifications for resources and prompts.

---

## Phase 3: Deployment and ecosystem (2-4 months)

Goal: easy to adopt for teams, and present where developers already work.

### [x] 3.1 GitHub Action for policy tests

Let teams review policy changes like code. `mcp-gateway-guard policy test FILE`
already exists (exit 0 if all pass, 1 otherwise).

- Add a composite action (`action.yml` at the repo root, or under
  `actions/policy-test/`) that installs a pinned version of the gateway and
  runs `policy test` on given files, with annotations on failures.
- Example workflow in `docs/policies.md`.
- Test it in this repo's CI on the example policies.

**Done when:** a pull request that breaks an expected verdict fails with an
annotation naming the case.

Done: `actions/policy-test` (installs the gateway at the action's own commit,
with that commit's locked dependencies) and `policy test --format github`.
CI (`policy-test-action.yml`) runs it on `examples/policy-tests/` on three
OSes and checks that a policy with one verdict broken fails with that case's
annotation.

### [x] 3.2 Ten more policy templates

Built-in templates today: `filesystem`, `github`, `postgres`, `sqlite`,
`slack`, `fetch`.

- Add templates for popular MCP servers, for example: Notion, Linear, Jira /
  Atlassian, GitLab, Google Drive, Stripe, AWS, Brave Search, Playwright,
  memory. **Take every tool name from that server's source or docs**, with
  the link in a comment; never guess names.
- Each template: reads allowed, writes need approval, destructive or
  money-moving tools denied or approval-only, a `policy test` file proving it.
- Good first issues: one template per issue (see 1.6).

**Done when:** each new template loads with `init --template NAME` and has a
passing `policy test` file.

Done: nine templates (`memory`, `brave-search`, `playwright`, `notion`,
`stripe`, `gitlab`, `google-drive`, `aws`, `atlassian`), each sourced and
tested through `init --template` and `policy templates NAME --tests`.
Linear was skipped: its docs (https://linear.app/docs/mcp) list no tools,
and the only named list is a deprecated community server.

### [x] 3.3 Helm chart

The release workflow already publishes a multi-arch image to GHCR with
provenance and SBOM. Add Kubernetes deployment on top.

- `deploy/helm/mcp-gateway-guard/`: Deployment, Service, ConfigMap for
  `gateway.yaml` / `policies.yaml`, Secret for the bearer token or OIDC
  settings, liveness and readiness probes on the existing health endpoints,
  a persistent volume or log shipping for the audit log, non-root security
  context, read-only root filesystem.
- `helm lint` and a `kind` install test in CI.
- `docs/operations.md`: a Kubernetes section.

**Done when:** `helm install` on a local `kind` cluster passes its readiness
probe and serves `search_tools`.

Done, **kind install unverified**: the chart, `helm.yml` (lint, template +
kubeconform, refused values, kind install that waits for readiness and calls
`search_tools`) and `tests/test_helm_chart.py`. helm lint, helm template and
kubeconform ran locally (Helm 4.3.3, kubeconform 0.8.0); the kind job has not
run, since the machine it was written on has no Docker or kind. The smoke
script was run against a local HTTP gateway.

### [x] 3.4 Agent framework examples

`docs/agents.md` covers Claude Code, Claude Desktop and LangGraph.

- Add working examples under `examples/agents/` for more frameworks, such
  as the OpenAI Agents SDK, LlamaIndex, CrewAI, and the Vercel AI SDK
  (TypeScript). Check each framework's current MCP client API in its docs.
- Each example: connect over stdio and over HTTP, show a denial being
  reported to the user, and handle an approval.
- Keep framework dependencies out of the gateway's own dependencies.

**Done when:** each example runs against the example servers with the
commands in its README.

Done: `examples/agents/` (OpenAI Agents SDK, LlamaIndex, CrewAI, Vercel AI
SDK). Each `--fake` path was run over stdio and HTTP against the example
servers, with a denial and an approval (and a refused approval); the
real-model paths need `OPENAI_API_KEY` and were not run.

### [x] 3.5 Team mode: approvals queue and audit viewer

Needs 2.3 (identity) first.

- Extend the localhost approval page (`src/mcp_gateway/approval_web.py`) into
  an authenticated admin page: pending approvals with who asked, live and
  past audit entries with filters, chain verification status, the active
  policy and its last reload.
- Read-only for policies at first (policies stay in Git, see 3.1).
- Security: same auth as 2.3, CSRF protection on approve/deny, loopback by
  default, a clear warning when bound elsewhere.

**Done when:** an admin can approve another user's call from the page, and
the audit entry names both people.

Done: `approval.web.team` ([design](docs/design/team-mode.md)).
`tests/test_team_mode.py` runs the Done-when end to end over HTTP with OIDC
(bob's call, alice approves from the page, the entry has `principal` and
`decided_by`); `bypass-corpus/approvals.yaml` holds 38 attack and allow cases.

### [ ] 3.6 Stretch: VS Code extension

A separate repository. Shows pending approvals as notifications with
Approve/Deny, and a panel with recent audit entries, using the HTTP endpoints
from 3.5. Write a short design note here first; build it only when 3.5 is
stable.

---

## Tracking

| Phase | Tasks | Done |
| --- | --- | --- |
| 1. Credibility | 1.1-1.6 | 5 / 6 |
| 2. Security and scale | 2.1-2.7 | 6 / 7 |
| 3. Ecosystem | 3.1-3.6 | 5 / 6 |

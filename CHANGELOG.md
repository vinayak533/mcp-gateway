# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html);
what counts as the public interface is in [docs/versioning.md](docs/versioning.md).

## [Unreleased]

## [0.2.0] - 2026-12-09

### Added
- An entry for the official MCP Registry, `server.json`
  (`io.github.vinayak533/mcp-gateway-guard`), with the `mcp-name:` line the
  registry checks in the PyPI description and a workflow that publishes it
  after a release (`docs/releasing.md#mcp-registry`).
- Team mode for the approval page, `approval.web.team`: with OIDC identity,
  named admins (users or groups) decide other people's calls from their own
  browser with their bearer token, and the call's audit entry names both
  (`principal` and the new `decided_by`). A decision is bound to the call's
  fingerprint and taken once; it must be a same-origin JSON POST (CSRF). The
  page also shows the newest audit entries with filters, the audit chain's
  verification and the policy's last reload. Loopback by default;
  `allow_remote` binds elsewhere with a warning; `separate_approver` stops
  anyone deciding their own call. Design: `docs/design/team-mode.md`.
- Agent framework examples, `examples/agents/`: the OpenAI Agents SDK,
  LlamaIndex, CrewAI (Python) and the Vercel AI SDK (TypeScript), each over
  stdio and Streamable HTTP, reporting a denial and waiting for an approval (on
  the web page for the Python clients, through MCP elicitation for the AI
  SDK). Each has its own README, pinned dependencies and a `--fake` mode that
  needs no model or key; none is a dependency of the gateway. Linked from
  `docs/agents.md`.
- A Helm chart, `deploy/helm/mcp-gateway-guard`: the release image (tag pinned,
  digest optional, `latest` refused) in Streamable HTTP mode, probes on `/livez`
  and `/readyz`, the bearer token from a Secret (yours, or one the chart makes;
  the chart does not render without one), config in a ConfigMap, the audit log
  on a PersistentVolumeClaim, and a locked-down pod (non-root, read-only root
  filesystem, no capabilities, no service account token) that its values
  schema keeps locked. CI lints it, validates it with kubeconform and installs
  it in kind, calling `search_tools` (`scripts/search_smoke.py`). See
  `docs/operations.md#kubernetes`.
- Nine more policy templates, each written for the tool names in its server's
  source or official docs (linked, with the version or date read, at the top
  of the rules): `memory`, `brave-search`, `playwright`, `notion`, `stripe`,
  `gitlab`, `google-drive`, `aws` (the AWS MCP Server) and `atlassian`
  (mcp-atlassian, Jira and Confluence). Reads run, writes need approval, and
  tools that move money, delete for good, share files, run code or read
  cookies are denied. Linear is not among them: it publishes no tool list.
  Every template is now tested through `init --template` and through
  `policy templates NAME --tests`, and `fetch` gained an unknown-tool sample.
- A GitHub Action for policy tests, `actions/policy-test`: it installs the
  gateway at the action's own commit (dependencies from that commit's
  `uv.lock`, into a virtual environment under `RUNNER_TEMP`) and runs
  `policy test` on the given files (paths or glob patterns), so a pull request
  that breaks an expected verdict fails with an annotation on the case's line,
  titled with its name. Inputs reach its steps only through environment
  variables and the files reach the gateway as separate arguments. CI runs it
  on the example policies on Linux and Windows, and checks that a policy
  with one verdict broken fails with that case's annotation. See
  `docs/policies.md#policy-tests-in-ci-github-actions`.
- `policy test` takes several files (every one runs; the worst result sets the
  exit status, 2 when a file or its policy cannot be read) and
  `--format github`, which adds an `::error` annotation per failing case on the
  line where it starts, and per unreadable file. The readable report is
  printed between `stop-commands` markers so that case names cannot inject
  workflow commands.
- `examples/policy-tests/`: test files for `config/policies.yaml` and
  `examples/configs/policies.readonly.yaml`.
- `evals/search_experiments.py` and `docs/search-at-scale.md`: what was tried
  to keep tool search accurate at 1,000 tools (other tool documents, BM25 at
  several weights, two-stage search, a cross-encoder reranker), each chosen
  on half the eval queries and reported on the other half. None reached 90%
  top-3 or beat today's search by more than one held-out query, so search is
  unchanged. The reranker is not an extra: it lost, and its training data is
  licensed for non-commercial research only.
- The injection scan reads through look-alike letters from other alphabets
  and through base64 and hex. Text is also matched in its TR39 skeleton
  (Unicode's `confusables.txt`, version 18.0.0, vendored in
  `src/mcp_gateway/data/unicode/` with its license and a pinned SHA-256 that
  is checked on load; `scripts/update_confusables.py VERSION` regenerates it;
  nothing is fetched at runtime), and runs of base64 (standard or URL-safe)
  and hex that decode to readable text are scanned too, two layers deep,
  within 64 KiB of decoded text and 64 runs per scan. A finding says
  `(in look-alike letters)` or `(decoded from base64)`. Applies to tool
  results and to tool descriptions. 24 new cases in
  `bypass-corpus/injection.yaml`. `evals/injection_false_positives.py`
  counts flags on text that should be clean; see `docs/testing.md`.
- Signed audit checkpoints. `audit keygen --out FILE` makes an Ed25519 key;
  `audit checkpoint --key FILE --out DIR` verifies the chain and signs the
  newest entry's hash into DIR (the key may also come from
  `MCP_GATEWAY_AUDIT_KEY`; neither key nor checkpoints may live in the audit
  log's folder); `audit verify --checkpoints DIR --public-key FILE.pub` fails
  when the log was cut off through, or rewritten since, any signed checkpoint,
  and when a checkpoint is forged, altered or missing. A checkpoint rotated
  away is accepted, with a warning, only when a later one is still in the log.
  See `docs/configuration.md#signed-checkpoints`.
- Multi-user identity over HTTP. `serve.auth.oidc` verifies each request's
  OIDC / JWT bearer token against the identity provider's JWKS (configured, not
  discovered; asymmetric algorithms only; `alg: none` and `HS*` refused; exact
  issuer; audience; expiry with `leeway_seconds`; `required_claims`; keys cached
  for `jwks_cache_seconds`, an unknown key id refetches at most once per
  `jwks_refresh_min_seconds`). A token that fails any check gets 401, never an
  anonymous caller. The token's user and groups become the principal: rules
  take `principals: {users, groups}` (several rules may share a `tool:` pattern;
  the first matching applies; no fall-through to a broader pattern, so no match
  is a deny with check `principals`); every audit entry written for a request
  carries `principal` and `groups`; approval prompts say who asks; rate limits
  are per user and per rule; information-flow labels are per user
  (`user:<id>`) instead of one scope for the whole gateway. `policy explain`
  takes `--user` and `--group`; `policy test` cases take `principal:`. A static
  `auth_token` still works as before (one principal, `token`). New
  `bypass-corpus/identity.yaml`. See `docs/configuration.md`,
  `docs/policies.md#rules-for-some-callers-principals` and
  `docs/design/identity.md`.
- HTTP: a read deadline for requests, which uvicorn lacks. A client must send a
  whole request (headers and body) within `serve.read_timeout_seconds` (10 s)
  of opening the connection or starting the request; slower clients
  (slow loris) are disconnected while `/livez` and real calls keep working.
  New `serve:` settings: `read_timeout_seconds`, `keep_alive_seconds` (5),
  `max_incomplete_request_bytes` (16384) and `max_connections` (off).
- Information-flow labels (taint tracking). A policy declares `labels:` with
  `sources` (path names such as `.env`, `*.pem` or a `secrets` folder; SQL
  tables; resources; whole tools), and a rule lists `blocked_after` or
  `approval_after`. A session that read a source is denied the blocked tools,
  or needs approval for them, with a message naming the earlier read ("this
  session read '.env' with files.read_file at 10:42:07 UTC"). Labels belong to
  the stdio process or, over HTTP, the principal; they survive a hot reload;
  input the matcher cannot decide adds the label. Audit entries gain
  `labels_added`, `label`, `label_source`, `labels_held` and, on reload,
  `labels_orphaned`. `policy test` cases take `after:`, `labels:` and `adds:`;
  `policy explain` takes `--label`. New `bypass-corpus/taint.yaml`. See
  `docs/policies.md#information-flow-labels` and `docs/design/taint.md`.
- A recordable 30-second demo: `docs/demo/demo.tape` for VHS, recorded with
  `make demo` / `.\make.ps1 demo` (a clear message and exit status 1 when VHS
  is not installed). It runs against the example SQLite server with a
  throwaway configuration in a temporary folder, and `tests/test_demo.py`
  replays its commands without VHS. See `docs/demo/README.md`.

### Changed
- `pyjwt[crypto]` (2.15.1 or later) is a direct dependency; it was already
  installed as a dependency of `mcp`.
- The Docker image's embedding model is a build argument, `EMBED_MODEL`
  (default `BAAI/bge-base-en-v1.5`, as before). The image has no network at
  runtime, so a `search.model` it did not bake in left search on keywords only;
  build with `--build-arg EMBED_MODEL=<model>` to match it. A test keeps the
  default equal to the config's.

### Fixed
- Relative paths in a symlinked `gateway.yaml` or `policies.yaml` (`cwd`,
  `audit.path`, `allowed_dirs`, `relative_to`) started from the symlink
  target's folder instead of the folder the file is listed in. In the Helm
  chart's pod, whose ConfigMap is `gateway.yaml -> ..data/gateway.yaml`, the
  audit log went to `/app/config/logs` on the read-only mount and the gateway
  exited with status 3 (CrashLoopBackOff). `policies.yaml` was already looked
  up in the listed folder; now its relative paths start there too.
- The SQL allowlist (`sql.mode: allowlist`) refused `AT TIME ZONE`
  (`now() AT TIME ZONE 'UTC'` in PostgreSQL), and with sqlglot 30.38 or later
  also SQLite's `date('now')`, which sqlglot now reads as
  `CURRENT_TIMESTAMP AT TIME ZONE 'UTC'`. `AtTimeZone` only converts a value,
  so it is now allowed.
- The nightly dependency check never passed. Its lowest job ran `uv sync` after
  `uv lock --resolution lowest-direct`, which re-resolved to the newest versions,
  so the lower bounds in `pyproject.toml` were never tested; both jobs now
  install the lock they resolved (`uv sync --frozen`). Both jobs also ran the
  test that `requirements.lock` matches `uv.lock`, which fails by design once
  the job re-resolves `uv.lock`; they now leave it out. Tests now check that every
  `uv sync` in the workflows, Makefile and Dockerfile uses `--locked` or
  `--frozen`, and that every test a workflow deselects exists.

### Security
- Locked `filelock` (a transitive dependency) at 4.3.3, up from 4.2.10, which
  `make audit-deps` flags for 30 advisories fixed in 4.3.0 (among them
  CVE-2026-144334, CVE-2026-144338, CVE-2026-144381 and CVE-2026-144388).

### Documentation
- The README's first screen says the problem in one sentence, keeps a slot
  for the demo recording, gives three checkable claims with links to what
  backs them, and a status line (version, what semantic versioning covers).
  The feature list and diagram moved to a new "How it works" section.
- A public bypass challenge in `SECURITY.md`: what counts as a bypass, what is
  out of scope, how to report, and a Hall of fame for confirmed reports.
  `bypass-corpus/CONTRIBUTING.md` explains how to add and run a corpus case,
  and a **Bypass corpus case** issue template takes non-sensitive additions.
- `docs/comparison.md` compares the gateway with eight other MCP gateways and
  tools (license, LLM in decisions, approvals, audit, tool search), with a
  source link for every cell and when to choose each one instead. Linked from
  the README.
- The README states the exact test count instead of "1,700+", with the
  command that measures it.
  `docs/testing.md` explains what the count includes, and its bypass-corpus
  table now matches the corpus (336 cases).

## [0.1.0] - 2026-12-04

First public release, on [PyPI](https://pypi.org/project/mcp-gateway-guard/) and
[npm](https://www.npmjs.com/package/mcp-gateway-guard).

### Gateway
- MCP server exposing two tools, `search_tools` and `call_tool`, in front of any
  number of stdio and Streamable HTTP servers.
- Semantic tool search with local embeddings (`BAAI/bge-base-en-v1.5`, FastEmbed,
  CPU), keyword (BM25) search until the model has downloaded, and a background
  download that never blocks the gateway.
- Downstream resources and prompts, as `mcp-gateway-guard://<server>/<uri>` and
  `<server>.<prompt>`, behind the same policy, cleaning and audit as tools.
- Progress notifications from downstream tools reach the client.
- Immediate MCP handshake: downstream servers connect in the background, and
  calls wait for the server they need.
- Stdio and Streamable HTTP for agents (bearer token, loopback by default,
  health and metrics endpoints), optional OpenTelemetry traces and metrics.

### Security
- Default-deny policy firewall: exact and wildcard rules, argument constraints,
  rate limits, SQL statement allowlists parsed per dialect, and path sandboxes
  that resolve symlinks, junctions and Windows path forms.
- `denied_names` in path rules keeps secrets (`.env`, private keys, `.git`, ...)
  out of reach inside an allowed folder.
- Human approval through MCP elicitation, the terminal or a localhost page; it
  fails closed when nobody can answer.
- Hash-chained JSON audit log with secret redaction, rotation and
  `audit verify`, safe for several gateways writing the same log.
- Tool results and resources are size-limited, stripped of hidden characters,
  optionally redacted, and scanned for injected instructions.
- Tool definitions are pinned: a tool whose definition changes is hidden and the change is audited.

### Setup
- One-command installers, `install.sh` and `install.ps1`.
- `init` imports the MCP servers of Claude Desktop, Claude Code, Cursor, VS Code,
  Windsurf, Zed and Cline and makes the gateway their only server; `undo`
  restores them. `install`, `doctor`, `migrate`, `models`.
- Built-in policy templates: `filesystem`, `github`, `postgres`, `sqlite`,
  `slack`, `fetch`. `policy test`, `policy explain` and `policy suggest`.
- npm launcher (`npx -y mcp-gateway-guard`) and a Docker image.

[Unreleased]: https://github.com/vinayak533/mcp-gateway/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/vinayak533/mcp-gateway/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/vinayak533/mcp-gateway/releases/tag/v0.1.0

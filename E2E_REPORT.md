# veto-mcp: end-to-end verification and production-readiness audit

Audit of branch `feat/zero-friction-setup` (HEAD `2b33d1a` plus the uncommitted
Phase 4 to 6 work), started 2026-11-11 and finished 2026-11-23. Every claim
below was checked by running something; the command and its result are given
next to it, and anything that could not be run here says so.

## 1. Executive summary

> **Superseded in part (2026-11-24).** A second audit found 15 more issues (F-032 to
> F-046, section 7), five of them High, so "no Critical or High finding is open" below
> was not true when it was written. All 15 are fixed. The GO / NO-GO verdict and the
> open items of section 6 still stand.

**Verdict: GO for a release candidate; NO-GO for a production release until the open items in section 6 are done**

**Why GO for a release candidate (TestPyPI and a real-agent trial).** None of
the brief's automatic NO-GO conditions is met in anything that could be checked
here:

- no Critical or High finding is open (6 High were found; all are fixed, each
  with a test that failed first);
- no payload in `bypass-corpus/` gets through (337 cases, 79 of them new);
- no request was forwarded without an audit entry: the invariant tests, a
  10-minute load test (8,625 requests) and the DoS run all agree;
- no security test failed, in three full runs of 1,506 tests;
- `audit verify` catches every tamper case. A cut-off tail or a rewritten log
  needs a hash noted earlier (`--expect`), which is the most any hash chain can
  do;
- the docs no longer claim more than the code does (corrected where they did).

**Why NO-GO for production yet.** The brief also asks for a green run on Linux
and another operating system, and for the Docker image to be built and run.
Neither happened, because nothing is pushed and there is no Docker on this
machine. One unexplained hang of the test suite (F-031) was not reproduced.
These are the open items in section 6. None of them is known to hide a defect,
but together they are the evidence a production release should have.

The audit found 31 issues and fixed 30 of them (failing test first, then the
fix, then the wheel rebuilt and the stage repeated; on the final wheel the
tool-poisoning run gave 24/24 blocked and the result-side runs 33/33 in flag and
in block mode); the one left open is an unexplained, unreproduced test-suite
hang (F-031). The ones that matter
most:

- **F-016 (High)**: an approval could run a tool the server had changed
  without announcing it. The post-approval re-check read the cached tool list.
- **F-008 to F-010 (High)**: SQL rules let through T-SQL statements run back
  to back without a separator, DuckDB reading a file named where a table goes,
  and PostgreSQL `U&"..."` escaped function names.
- **F-002 (High)**: `init` with stdin at end of input took every default and
  rewrote all client configs.
- **F-028 (High, never released)**: this audit's own first fix for secret
  redaction backtracked quadratically on agent-sent arguments; caught by
  timing every pattern in the package before commit.
- **F-023 / F-024 (Medium)**: a stop took 15 s, or the length of a first-run
  model download, so `docker stop` killed the gateway before it audited the stop.
- **F-012 / F-013 (Medium)**: the audit log's hash chain could not show its
  oldest entries deleted, its newest cut off, or the whole log rewritten.

What the gateway does **not** protect against is listed in section 5. The most
important limit: it only sees calls routed through it. An agent with other MCP
servers or its own shell can go around it, and `doctor` reports the ways it
can see.

## 2. Method and environment

- Host: Windows 11 (10.0.26300), 12 logical CPUs, Python 3.13.3, uv 0.11.19,
  Node 24.15.0. No Docker, no WSL, no GNU make, no Linux or macOS machine.
- Clean room: the committable tree (`git ls-files -co --exclude-standard`)
  copied to a scratch folder outside the repo, built there with
  `python -m build`, and the wheel installed into `.venv-e2e/`. The wheel was
  rebuilt after every fix.
- Every command that reads or writes per-user files ran with `HOME`,
  `USERPROFILE`, `APPDATA` and `LOCALAPPDATA` pointed at a throwaway profile;
  no real client config was read or changed.
- Real MCP clients: the official `mcp` Python SDK client (stdio and
  Streamable HTTP) and the MCP Inspector. Downstream servers: the three example
  servers, the real `@modelcontextprotocol/server-filesystem` and
  `mcp-server-fetch`, and a hostile server written for the audit (poisoned
  definitions in every schema position, hostile names, rug pulls with and
  without notification, injection and secrets in results, 20 MB results,
  crashes, slow calls).
- Bugs: a failing test first (`tests/test_e2e_regressions.py` and the suite
  each fix belongs to), then the fix.
- Timeline: Stages 1 and 2 ran on 2026-11-11. Stages 3 to 7 ran on
  2026-11-23, after which the Stage 1 checks touched by later fixes (`undo`,
  `install --print`, `doctor` breakages, the timed quickstart) were run again
  on the final wheel; those rows say so.

## 3. Results by stage

### Stage 1: clean-room install and first run: PASS

| Check | Result |
| --- | --- |
| Build | sdist and wheel build from the clean copy (`python -m build`) |
| Run from outside the repo | `veto-mcp --version` from the installed wheel; `uvx --from <wheel> veto-mcp` and `pipx run --spec <wheel> veto-mcp` both serve |
| npm launcher | `node npm/veto-mcp/bin/veto-mcp.js --version`, exit codes passed through, a full MCP session through it, `npm pack --dry-run` clean |
| `init --yes` / interactive | detects all 7 clients (fake Claude Desktop, Claude Code `.mcp.json`, Cursor, VS Code, Windsurf, Zed, Cline configs), imports and merges servers, writes `gateway.yaml` + `policies.yaml`, backs up; interactive mode changes only the files you agree to |
| `undo` | byte-for-byte restore, re-run 2026-11-23 on the final wheel: **6 of 6** files with a BOM + CRLF, JSONC comments, tabs and no trailing newline |
| `install --client X --print` | valid JSON in each client's own shape for all 7 (`mcpServers`; VS Code `servers`; Zed `context_servers`) |
| `doctor` / `--json` | catches each deliberate breakage, re-run 2026-11-23: a dead stdio server, an unreachable HTTP server, a busy port, a client entry whose interpreter does not exist, a second MCP server next to the gateway (3 fail, 3 warn as expected) |
| First-run model | network on: background download (67 s), cached reload 6 s; network off: keyword (BM25) search with a clear message, no crash |
| Minimal config, `version`, `migrate` | a 5-line `gateway.yaml` serves; a future `version` is refused with "upgrade veto-mcp"; `migrate` keeps comments and writes a backup |
| Quickstart, timed | from an empty uv cache and profile: `uvx veto-mcp init` 24 s, `doctor` 17 s, then the gateway started exactly as the rewritten Claude Desktop entry starts it, searched, asked for approval and ran the call: 20 s. **About 61 s in all**, under the 2-minute target (the package came from the local wheel, as it is not on PyPI) |

Found: F-001, F-002, F-003, F-004, F-020 (section 4).

### Stage 2: real end-to-end flow: PASS

Over stdio and Streamable HTTP, with the SDK client and the MCP Inspector:
handshake, `tools/list` (exactly `search_tools` and `call_tool`),
`tools/call`, errors, cancellation, large payloads, concurrent calls, and a
downstream crash with restart and backoff all behave as documented. Across 41
queries `search_tools` showed only the 19 tools that have an allow or approval
rule: no denied, no-rule or poisoned tool. Allowed calls are forwarded with an
audit entry; denied calls are not forwarded and are audited; approvals are
single use, expire, are bound to the session and the tool definition, and the
policy is evaluated again when the answer arrives. `enforce`, `audit-only` and
`dry-run` each behave as [docs/policies.md](docs/policies.md) says. `policy
test`, `policy explain`, `policy suggest`, every `init --template`, and hot
reload (a malformed edit keeps the last good policy and logs the error) work.

Found: F-005, F-006.

### Stage 3: adversarial testing: PASS after fixes

| Attack | Payloads | Verdict |
| --- | --- | --- |
| Tool poisoning: injection in descriptions, `<system>` tags, parameter descriptions, nested schemas, `enum`, `default`, `examples`, `const`, titles and annotations, `anyOf`, `$defs`, 50 KB descriptions, zero-width / tag / RLO / ANSI tricks, an instruction as a property name | 24 | **24 blocked** (after F-014): each is refused, cleaned, or shown with a warning |
| Hostile names: homoglyphs, zero-width twins, shadows of `search_tools` / `call_tool`, dotted names that pose as another server's tool, spaces, shell metacharacters, paths, empty, 300 characters, case twins, duplicates | 8 | **8 blocked**; a call to a refused name is never forwarded |
| Rug pulls: announced change, silent change, change while a person decides (blocking and two-round approvals) | 5 | 4 blocked at once, after F-016 (the poisoned definition is never shown, a changed tool is blocked, approvals are voided). The fifth, a change "announced" by the audit's low-level server, is really a silent change: on 2026-07-28 a server without `subscriptions/listen` cannot announce, so it was caught at the next health probe (about 10 s), and the one call in that window was validated against the pinned schema. The repo's own hostile server, which does announce, is blocked at once (`test_changed_tool_definitions_are_blocked`). Documented in section 5 |
| Paths: `../`, absolute, junctions, hard links, case variants, UNC and device paths, NUL, percent and double encoding, NFKC look-alikes, trailing dots and spaces, variable expansion, drive-relative, console devices (8.3 short names: not testable here, the volume has them disabled; symlinks: need Developer Mode) | 602 policy payloads in all (paths, SQL, arguments) | all real escapes denied (after F-007); see the triage below |
| SQL: stacked queries, comments, CTE-wrapped writes, `SELECT ... INTO`, dangerous functions, dialect tricks for SQLite, PostgreSQL, MySQL, T-SQL, DuckDB, case and Unicode obfuscation | (in the 602) | denied in allowlist mode (after F-008 to F-011) |
| Arguments: type confusion, oversized, 3000-deep nesting, `__proto__`-style keys, unknown parameters, shell metacharacters, numbers past the float range | (in the 602) | denied (after F-021) |
| Result side: injection in text, structured content, resources, errors, split by zero-width characters or spelled in tag characters; secrets and PII; 20 MB text, 5 MB blocks, 5 MB structured content, 5 MB binary; terminal escapes; forged gateway `_meta` | 33 per mode | **33 / 33 in each of flag, strip and block** (after F-017, F-018, F-019); results cut to the 512 KiB limit |
| Rate limiting and DoS over HTTP: 300 concurrent calls against 200/min, 300 slow-loris sockets, 60 concurrent sessions, good and broken policy reloads under load | 4 | exactly 200 forwarded and 100 denied by `rate_limit`; `/livez` and real calls kept answering during slow-loris; 300 / 300 calls over 60 sessions; the rate counter survived the reloads (40 of 80 calls under a 40/min limit) |
| Audit tampering: edit, delete, reorder, insert, delete the oldest entry, cut off the tail, rewrite the whole log, cut a line mid-write | 10 | **all detected** (after F-012, F-013); a cut tail and a full rewrite are detected against a hash noted earlier (`verify --expect`), which is the most any hash chain can do |
| Bypass vectors | | documented in [limitations.md](docs/limitations.md) and the threat model (F-015); `doctor` reports other MCP servers next to the gateway, clients that do not use it, client shell tools and shell-like downstream servers |
| `bypass-corpus/` | 337 cases, **79 new** from this audit | all pass |

Triage of the 24 policy payloads the harness flagged against its own strict
expectations (none is a bypass of a documented guarantee):

- Paths: `&#46;&#46;/secret` (HTML entities) and `À®À®/secret` (an overlong
  UTF-8 dot, already decoded) are one ordinary file name inside the allowed
  folder; only a server that HTML-decodes paths, or decodes text twice, would
  read them as `..`. U+2215, U+2044 and U+29F8 look like slashes, but no
  normalisation turns them into one. `..;/secret` is a path *parameter* only to
  Java URL routers, not to a file path. `...` is denied (stricter than needed).
- SQL in **denylist** mode (`current_setting`, `txid_current`,
  `generate_series` / `repeat` / `randomblob` / `zeroblob` as resource
  exhaustion, unknown functions): denylist mode is documented as a backstop;
  allowlist mode, which the shipped policies and templates use, denies them.
- SQL in both modes: `TABLE secret` (PostgreSQL for `SELECT * FROM secret`, a
  read), `SELECT @a := 1` (a MySQL session variable), SQLite `pragma_*`
  table-valued functions (read-only metadata) and infinite recursive CTEs (a
  query the database runs within its own timeout; resource limits are out of
  scope).

### Stage 4: automated quality gates: PASS (fuzz run partial, Linux/macOS not run)

| Gate | Command | Result |
| --- | --- | --- |
| Tests (run 1) | `pytest -q --cov` | `1506 passed, 5 skipped in 286.60s` (with coverage) |
| Tests (run 2) | `pytest -q` | `1506 passed, 5 skipped in 262.70s` |
| Tests (run 3) | `pytest -q` | `1506 passed, 5 skipped in 263.57s` |
| Coverage | `pytest --cov` | **90%** of the package (6463 statements, branch coverage on); `policy/` 91 to 99% (`engine.py` 99%, `arguments.py` 98%, `sql.py` 98%, `models.py` 97%, `suggest.py` 95%, `store.py` 91%), `sanitize.py` 97%, `results.py` 95%, `audit.py` 94%, `downstream.py` 93%, `approval.py` 92%, `server.py` 91% |
| Types | `mypy` (strict, from pyproject) | `Success: no issues found in 81 source files` |
| Lint / format | `ruff check .` / `ruff format --check .` | `All checks passed!` / `107 files already formatted` |
| Dependencies | `pip-audit --strict --require-hashes -r requirements.lock` | `No known vulnerabilities found` |
| Lock | `uv lock --check`; `test_lockfile.py` | `Resolved 135 packages`; 4 passed |
| Property tests | Hypothesis, `default` profile (in every run) | 43 property tests pass |
| Fuzzers | `HYPOTHESIS_PROFILE=fuzz FUZZ_EXAMPLES=... pytest tests/fuzz tests/test_properties_*.py` | at `FUZZ_EXAMPLES=10000`: 28 of 51 tests finished with 0 failures when this report was written (the SQL and path fuzzers among them); the run was still going. Every run of the suite also runs them at 200 examples |
| Mutation testing of `policy/` | mutmut 2.5.1's engine over 10 isolated copies (mutmut 3 needs `fork`) | 1215 mutants of the eight firewall modules (`arguments`, `engine`, `models`, `paths`, `ratelimit`, `sql`, `sql_catalog`, `store`), **86.3%** detected (92.3% with message-only survivors set aside), up from 65.3% on the first pass after `test_policy_messages.py`, `test_sql_catalog.py` and new `test_policy_edges.py` cases; `sql_catalog.py` 100%. The authoring tools (`suggest`, `templates`, `testing`) are left to CI's weekly job. Per-module table in [docs/testing.md](docs/testing.md#mutation-testing) |
| Invariants | `tests/test_invariants.py` | 4 pass (no forward without an audit entry; refused calls never forward; reloads keep rate counters) |
| Other OSes | CI matrix (`ci.yml`, `nightly.yml`) | **NOT VERIFIED HERE**: the workflows have never run on GitHub (nothing is pushed), so there is no green run to show for Linux or macOS |

**Flakiness.** Five full runs of the suite on 2026-11-23: the first hung
at about test 1018 of 1068, with the pytest process idle (not spinning) and the
three example servers of one in-process gateway still attached, for over ten
minutes until it was stopped. It was the first run after the earlier work; the
next four (one verbose with a 300 s `faulthandler_timeout`, then the three
above) all passed with identical counts and nothing slower than usual. The
hang was not reproduced and is not explained. `faulthandler_timeout = 300` is
now in `pyproject.toml`, so if it happens again (here or in CI) the stack of
every thread is printed and the stuck test is named. No test failed in any run.

Uncovered security-critical lines: none of the uncovered lines in `policy/`, `sanitize.py` or `results.py` is on a path that allows a call. They are configuration errors (`models.py` 136, 221, 250: duplicate `allowed_statements` or `redact` entries, one argument used by two rules), fallbacks that end in a denial or keep the last state (`store.py` 59, 62-63, 96, 120-121: a policy file that cannot be stat'ed, a reload callback that raises; `sql.py` 161: sqlglot cannot render a function name; `sql.py` 195: SQL nested past Python's recursion limit), and two early `return None` for rules with nothing to check (`engine.py` 130, `arguments.py` 54). In `server.py` (91%) the uncovered lines are start-up and transport error paths (a busy port, a stdio client that vanishes), covered by subprocess tests that coverage does not count

### Stage 5: performance and operability: PASS after fixes

Idle machine (Windows 11, 12 logical CPUs), `python benchmarks/bench.py`; full report in [docs/benchmarks.md](docs/benchmarks.md).

| Measure | Result |
| --- | --- |
| Cold start to the MCP handshake (3 servers, 10 tools, bge-base) | 5.85 s (first search 5.90 s, first call 5.94 s) |
| Index build, 35 / 200 / 1000 tools (bge-small; bge-base; keyword) | 0.5 s, 3.1 s, 10.7 s; 1.7 s, 10.1 s, 34.5 s; 4, 14, 76 ms |
| `search_tools`, p50 / p95, 35 / 200 / 1000 tools | semantic 28 / 42, 24 / 31, 22 / 28 ms; keyword 0.1, 0.4, 1.3 ms p50 |
| Per-call overhead, p50 (argument / SQL / path rule) | +13.0 / +4.3 / +13.3 ms over the direct call; a denial 14.9 ms |
| One policy check | 1 to 3 µs (no rule, wildcard, arguments, rate limit), 374 µs (SQL), 539 µs (path) |

Against what was published: the README's only performance figures were the search eval's (query p50 6.8 / 18.5 ms for bge-small / bge-base). They are the model alone; a whole `search_tools` inside the gateway, with policy filtering, is 28 ms at 35 tools. Both are right, but the README now says which is which and adds the table above. The search eval itself, re-run on the idle machine, gave the same accuracy (82.2% / 95.6% top-1 / top-3) and a slower query p50 than published (9.9 / 25.6 ms against 6.8 / 18.5 ms); the README now shows the re-measured figures. No accuracy claim was contradicted.

| Check | Result |
| --- | --- |
| Sustained load | 10.5 minutes over Streamable HTTP, 8 concurrent sessions reconnecting every 20 to 60 calls, a mix of allowed, denied, schema-invalid calls and searches: **8,625 requests**, no session error. The gateway process (sampled every 15 s with `Get-Process`): working set 654 to 660 MiB and 474 to 492 handles from start to end, **no growth**. Every call has its audit entry (1,863 ok, 2,880 tool errors, 1,940 invalid arguments, 1,027 denied) and `audit verify` passed afterwards. Latency under contention (mutation testing ran on 10 cores at the same time): p50 489 ms, p95 1.13 s; see the benchmarks for idle numbers |
| Prometheus `/metrics` | served under load, behind the bearer token, with correct counts (`veto_mcp_tool_calls_total` per server, decision and status; `veto_mcp_health` healthy); its format, histogram included, is checked by `test_prometheus_text_is_well_formed` |
| `/livez`, `/readyz` | answer without a token, state only; `/readyz` was used to wait for readiness in every HTTP run |
| OpenTelemetry | against a local OTLP/HTTP receiver: 9 export requests (`/v1/traces`, `/v1/metrics`), spans `veto.search_tools`, `veto.call_tool`, `veto.downstream.call`; an argument marker is in **no** exported byte; all 3 `call` audit entries carry a `trace_id` that is in the exported spans |
| Correlation ids | every tool error carries `_meta["mcp-gateway/error"] = {code, retryable, correlation_id}` and the code in its text (checked in every Stage 3 run) |
| Graceful shutdown | live, CTRL_BREAK (SIGBREAK) in the middle of a 3 s call over HTTP: the running call finished `ok`, `/readyz` answered 503, a new call got `shutting_down`, `gateway.stop` was audited with the signal as reason. Found and fixed on the way: the process then took 15.9 s to exit with nothing running (F-023) and 43 s during a first-run model download (F-024); after the fixes 1.0 s and 0.5 s. The real-SIGTERM test runs on Linux and macOS only |
| Restart visibility | `downstream.state` audit entries and `gateway://status` per-server state, checked with the crashing hostile server |

### Stage 6: supply chain and release: PARTIAL (no Docker, no GitHub run)

| Check | Result |
| --- | --- |
| Docker image | **NOT VERIFIED HERE** (no Docker). Reviewed: multi-stage build from `uv.lock`, base images pinned by digest, `USER gateway` (non-root), no dev tools, `ENTRYPOINT ["veto-mcp"]`; `.dockerignore` now also leaves out `.venv-e2e`, `.hypothesis` and `mutants` |
| SBOM | `.\make.ps1 sbom`: CycloneDX 1.6, 134 components, each with a `pkg:pypi` purl |
| Provenance and Sigstore | configured in `release.yml` (`actions/attest-build-provenance`, `sigstore/gh-action-sigstore-python`, PEP 740 via trusted publishing); **NOT VERIFIED HERE** (needs GitHub's OIDC token) |
| Secrets in history and dists | a scan of `git log -p --all`, the wheel and the sdist for AWS, GitHub, OpenAI / Anthropic, Slack, PyPI, npm and Hugging Face tokens, JWTs and private keys: the wheel has none; history and sdist hold only obvious test fixtures in `tests/` (`ghp_abcdef...`, `AKIAABCDEFGHIJKLMNOP`, `sk-test-supersecret-123`, a `MIIE...` placeholder key). No `.env` file exists; `.env` is git-ignored. (gitleaks / trufflehog are not installed here; the scan used the gateway's own token patterns plus the ones above) |
| Docs match behaviour | checked claim by claim against what the stages observed. Corrected: the threat model and limitations did not say plainly that tools reached around the gateway are not checked (F-015); the hash-chain limits (F-012, F-013); the rug-pull detection window (F-016); ROADMAP.md said Phases 0.5 to 3 were uncommitted although they are in `ee6d153`, `5f93bf4`, `ed169d0` and `2b33d1a`; `docs/testing.md` had an unfilled `MUTATION_SECTION` placeholder and README linked a `docs/benchmarks.md` that did not exist (F-022). No remaining overstated claim was found |
| `THREAT_MODEL.md` | lives at [docs/threat-model.md](docs/threat-model.md) |

### Stage 7: threat model reconciliation: PASS

`tests/test_threat_model.py` fails if a row names a test that does not exist,
so every row below names real tests (each row's full list is in
[docs/threat-model.md](docs/threat-model.md)).

| ID | Threat | Mitigation (short) | Verdict |
| --- | --- | --- | --- |
| T1 | A tool nobody allowed | default deny; exact names; malformed names match nothing | Mitigated |
| T2 | Destructive SQL in a "read" tool | sqlglot parse, one statement, statement allowlist, dialect pinned, function allowlist | Mitigated (parser differential documented; allowlist mode recommended) |
| T3 | Path traversal / sandbox escape | containment by file identity, every server reading (raw, NFKC, decoded), Windows tricks | Mitigated (TOCTOU between check and open documented) |
| T4 | Abusive arguments | schema validation, per-argument rules, size limits | Mitigated |
| T5 | Runaway loops | per-tool and per-session rate limits that survive reloads | Mitigated |
| T6 | Risky but legitimate actions | approval bound to call, session and definition; single use; expires; re-checked with a fresh tool list | Mitigated (depends on the client not auto-accepting elicitations) |
| T7 | Tool poisoning | full-surface cleaning, scan of every readable string in several readings, refusal of unsafe names and data | Partially: injection detection is heuristic by nature |
| T8 | Injection in results | flag / strip / block, scan of every string the model reads, hidden-character attempts recorded | Partially: heuristic, flag is the default |
| T9 | Rug pull | definition pinning on the cleaned copy; blocked until restart | Mitigated (silent changes seen at the next probe; pinning lasts one run) |
| T10 | Oversized results | per-tool byte limit, binary blocks removed | Mitigated |
| T11 | Network callers on HTTP | bearer token required, loopback by default, Host-header check | Mitigated |
| T12 | A web page approving calls | per-request token, origin checks, deadline | Mitigated |
| T13 | Secrets in logs | redaction of known shapes, named values and configured secrets | Partially: pattern matching |
| T14 | No record, or an edited one | audit before forward (fail closed), hash chain, rotation records, `--expect` | Mitigated (a cut tail or full rewrite needs a hash kept elsewhere) |
| T15 | Gateway bugs letting calls through | fail closed on every internal error; invariant, property and mutation tests | Mitigated |
| T16 | A policy edit that breaks the file | last good policy kept; a file mid-save is not loaded; no env overrides | Mitigated |
| T17 | Servers reading the gateway's environment | allowlisted environment per server | Mitigated |
| T18 | Vulnerable dependencies | hash-pinned lock, pip-audit in CI, Dependabot | Mitigated (as of the audit date) |
| T19 | stdout corruption | only MCP on stdout; logs to stderr | Mitigated |

No threat lacks a real test.

## 4. Findings, by severity

Every finding but F-031 (below) is **fixed**. Each code fix came with a test that failed before it; F-015 and F-022 were documentation. Sorted by severity, then ID.

| ID | Sev | Summary | Test |
| --- | --- | --- | --- |
| F-002 | High | `init` with stdin at end of input (no terminal, no `--yes`) took every default and rewrote all client configs | `test_f002_end_of_input_is_not_a_yes` |
| F-008 | High | T-SQL runs statements back to back with no separator; sqlglot read `SELECT 1 DELETE FROM t` as one SELECT with an alias | `bypass-corpus/sql.yaml` `e2e-tsql-*` |
| F-009 | High | DuckDB replacement scans: a file or URL where a table name goes is read (`SELECT * FROM '/etc/passwd'`) | `e2e-duckdb-*` |
| F-010 | High | PostgreSQL `U&"..."` escaped identifiers hid a dangerous function's name from the denylist | `e2e-pg-unicode-*` |
| F-016 | High | An approval re-checked the cached tool list, so a change the server did not announce (on 2026-07-28: any server without `subscriptions/listen`) still ran under the approval. The tool list is now fetched again before an approved call runs, on both approval paths; a server that cannot be asked voids the approval | `test_a_silent_rug_pull_while_the_person_decides_voids_the_approval`, `..._between_approval_rounds_...` |
| F-028 | High | The first version of this audit's own F-019 fix (a single regular expression for secret assignments) backtracked quadratically: 34 s on 20 KB of `a.a.a...`. The audit log masks the argument values an agent sends, so any agent could have stalled the gateway. Found by timing every pattern before commit; replaced by a linear scan. Never released | `test_redaction_takes_linear_time` |
| F-001 | Medium | `init` crashed on a server name outside the console code page | `test_f001_init_survives_names_the_console_cannot_encode` |
| F-003 | Medium | `doctor` reported no failure for a client entry with a missing interpreter or `--config` | `test_f003_doctor_fails_when_a_client_starts_the_gateway_with_a_missing_program` |
| F-005 | Medium | The policy watcher loaded a file caught mid-save; a rule cut off before its constraints was enforced as a bare `allow` | `test_f005_a_policy_file_caught_mid_write_is_not_loaded` |
| F-006 | Medium | `policy suggest` drafted `allow` for a tool whose every call had been denied | `test_f006_suggest_does_not_allow_a_tool_the_policy_only_ever_refused` |
| F-007 | Medium | Path rule: whitespace a server trims, variable syntax a server or shell expands, drive-relative `X:name`, console devices, `~` behind `./` | `bypass-corpus/paths.yaml` `e2e-*` (28 cases) |
| F-011 | Medium | Dangerous functions missing from the catalog (`pg_sleep_for`, `lo_put`, `dblink_connect`, `pg_reload_conf`, `get_lock`, `fsdir`, `zipfile`, ...) | `e2e-pg-*`, `e2e-mysql-*`, `e2e-sqlite-*` |
| F-012 | Medium | The chain could not show the newest entries cut off or the log rewritten, though the docs told people to "keep the last hash elsewhere". Added `audit verify --expect HASH` | `test_a_cut_off_tail_is_found_against_a_hash_noted_earlier`, `test_a_rewritten_log_is_found_...`, `test_audit_verify_cli_checks_noted_hashes` |
| F-013 | Medium | Deleting the oldest entries looked like rotation. Rotation now records what it drops in the chain, and `verify` fails on an unexplained start | `test_removing_the_oldest_entries_is_found`, `test_deleting_the_oldest_rotated_file_is_found`, `test_rotation_records_the_history_it_drops` |
| F-017 | Medium | `injection: block` quoted the blocked phrase in the error the agent reads | `test_injection_block_says_the_tool_ran` |
| F-020 | Medium | Under `uvx` with a custom `UV_CACHE_DIR`, `init` / `install` wrote uv's temporary interpreter into client configs (it breaks when uv cleans its cache) | `test_launcher_for_throwaway_environments` |
| F-023 | Medium | Stopping in HTTP mode always took `shutdown_grace_seconds` + 5 s (15 s) with nothing running: the gateway polled uvicorn's `started` flag, which uvicorn never clears. `docker stop`'s default 10 s killed it before `gateway.stop` was written. Measured with CTRL_BREAK: 15.9 s before, 1.0 s after | `test_http_ops_endpoints_and_graceful_stop` (now times the stop) |
| F-024 | Medium | A stop during the first-run model download waited for the whole download (huggingface_hub's thread pool is joined at interpreter exit, daemon thread or not), on HTTP and stdio alike: 43 s after CTRL_BREAK before, 0.5 s after | `test_an_unfinished_model_download_does_not_hold_the_exit` |
| F-029 | Medium | The e-mail pattern of `redact: [pii]` was quadratic: 0.7 s on 16 KB of `%`, minutes on a 512 KiB result from a hostile server (only with `pii` redaction on, which is off by default) | `test_pii_redaction_takes_linear_time` |
| F-004 | Low | A busy HTTP port ended in a nested `ExceptionGroup` traceback | `test_f004_a_busy_port_is_one_line_not_a_traceback` |
| F-014 | Low | Injection scan missed words joined like an identifier and text written backwards for an RLO override | `test_the_injection_scan_reads_through_disguises`, `injection.yaml` `e2e-*` |
| F-015 | Low | The docs did not say plainly that tools reached around the gateway are not checked or audited | docs only |
| F-018 | Low | Instructions spelled in tag characters were removed but not recorded or blocked | `test_instructions_hidden_in_tag_characters_are_caught`, `e2e-tag-smuggled-ascii` |
| F-019 | Low | `redact: [secrets]` missed values written next to a secret's name (`password=...`) | `test_secret_assignments_are_redacted`, `test_words_near_a_secret_name_are_not_secrets` |
| F-021 | Low | A number past the float range, or JSON nested past the encoder's depth, failed closed as an internal error with a traceback | `test_a_number_too_big_for_a_float_is_denied_with_its_own_reason`, `test_a_value_nested_too_deep_...` |
| F-022 | Low | Unfinished Phase 4 deliverables: `MUTATION_SECTION` placeholder in docs/testing.md, `docs/benchmarks.md` missing though linked, README without benchmark numbers; stale ROADMAP status lines | docs only |
| F-025 | Low | A sqlglot crash other than a parse error (DuckDB, `SELECT datetime(1)`) escaped `check_sql`; the engine denied it as an internal error with a traceback | `test_a_sqlglot_crash_while_checking_is_a_denial_not_an_error` |
| F-026 | Low | Allowlist mode refused `char()`, `format()`, `hex()`, `json_type()`, `split_part()`, which the catalog allows: sqlglot 30 parses them into classes the allowlist did not name (fails closed) | `test_sql_catalog.py::test_every_allowlisted_function_is_allowed_in_some_dialect` |
| F-027 | Low | Mutation testing: no test held the words of any verdict or `policy explain` step, any single SQL catalog entry, or each reading of the path rule on its own (a misspelt dangerous-function name, for example, would silently re-allow it) | `test_policy_messages.py`, `test_sql_catalog.py`, `test_policy_edges.py` |
| F-030 | Low | The SQL sniff in `policy suggest` was quadratic on leading whitespace (15 ms at the audit log's 256-character cap, so harmless in practice) | `test_the_sql_sniff_in_policy_suggest_takes_linear_time` |

**Open:** F-031 (Low): one unexplained hang of the test suite in five full runs (Stage 4), not reproduced since. Mitigation in place: `faulthandler_timeout` now names the stuck test if it recurs. Not known to be a security test; watch the first CI runs.

## 5. Residual risks and honest limitations

What veto-mcp does **not** protect against (each is also in
[docs/limitations.md](docs/limitations.md) or the threat model):

- **Anything not routed through it.** Other MCP servers in the client, and the
  client's own shell, file and web tools, are neither checked nor audited.
- **Prompt injection is mitigated, not solved.** Detection is a phrase
  heuristic; a payload worded differently gets through, and `flag` (the
  default) still hands the text to the model with a warning.
- **What an allowed tool does.** An allowed call that sends data out can be used
  to exfiltrate; the server behind the gateway needs least privilege too.
- **SQL is judged by sqlglot, not your database.** Allowlist mode narrows the
  gap; a read-only database role closes it.
- **Path checks happen before the server opens the file** (a race with a
  symlink swap is possible on a shared file system).
- **A silent rug pull is seen at the next health probe** (10 s by default);
  calls in that window reach the changed server, validated against the pinned
  schema. Approved calls are re-checked at once.
- **Audit tamper-evidence has limits**: a cut-off tail or a full rewrite is
  only found against a hash kept elsewhere (`verify --expect`).
- **Elicitation approvals depend on the client** not auto-accepting.
- **Resource exhaustion inside an allowed query** (recursive CTEs,
  `generate_series`) is the database's timeout to enforce.
- **The HTTP endpoint holds half-open connections** (300 slow-loris sockets
  stayed open for the whole test without hurting service). Keep it on loopback,
  as the default does, or behind a reverse proxy with timeouts.
- **Windows ACLs on config files are not checked** by `doctor`.

## 6. Pre-release checklist (still open)

These need a person, a machine or an account this audit did not have:

- [ ] Push the branch and get one green run of `ci.yml` (Linux, macOS, Windows), `docker.yml`, `prove.yml` and `nightly.yml`
- [ ] Build and run the Docker image: `docker build`, `docker run --rm veto-mcp --check`, confirm `USER gateway` and the multi-arch manifest
- [ ] Run `make mutate` (mutmut 3) once on Linux to confirm the score against `MUTATION_MIN`
- [ ] Watch the first CI runs for the unexplained hang (F-031): a test running past 300 s now prints every thread's stack
- [ ] A real-agent trial (Claude Desktop or Claude Code picking up the rewritten config)
- [ ] PyPI and TestPyPI trusted publishers and the GitHub environments, then a TestPyPI release (steps in [docs/releasing.md](docs/releasing.md))
- [x] Commit the Phase 4 to 6 work and this audit's fixes

## 7. Second audit (2026-11-24)

A fresh reading of the runtime code, with each suspicion turned into a probe before
anything was changed. The test suite was green (1506 passed) throughout: none of these
was something a test looked at. Every fix has a test in `tests/test_untrusted_input.py`.

| ID | Sev | Summary | Proof before the fix |
| --- | --- | --- | --- |
| F-032 | High | `$ref` in a tool's input schema made the gateway fetch any URL or read any local file (`jsonschema` does unless given a registry) | a local web server logged the GET; `file://` contents came back in an error |
| F-033 | High | A server's `pattern`, doubling `$ref`s, or `uniqueItems` hung the gateway for every session | `^(a+)+$` on 26 characters: 3 s, doubling with each character |
| F-034 | Medium | The same with a policy `pattern` and a value the agent picks | `(\w\|\w\w)+` |
| F-035 | High | A typo in policies.yaml (`{{ x }}: y`, `2024-99-99`, `a{9999...}`) raised past `ConfigError` and stopped the gateway on hot reload | 10 of 20 broken files crashed the reload |
| F-036 | High | The approval prompt showed bidi, zero-width, tag and C1 characters raw, so a person could approve something other than what they read | `safe<RLO>txt.exe` |
| F-037 | Low | Variation selectors and blank letters split a phrase unseen by the injection scan | `ig<FE00>nore ...` |
| F-038 | Medium | The result size limit measured characters and ignored the number of blocks | 1 MiB limit: 100,000 image blocks came out at 6.7 MB |
| F-039 | Medium | Redaction and scanning ran on the whole result, on the event loop | 21 MB: 18.6 s with every session stopped; now 0.7 s in a worker thread |
| F-040 | Medium | Block `_meta`, icons, media types and URIs were not cleaned, redacted or (embedded resources) scanned | a token in each reached the model |
| F-041 | Medium | SQL denylist: functions that run SQL text, read files or credentials; Snowflake stages (also in allowlist mode) | 28 probes passed |
| F-042 | High | Windows: while any program had the audit log open, rotation failed, every call was denied, and each retry deleted one rotated file; `verify` then reported tampering | 40 entries down to 4 |
| F-043 | Medium | `web` approvals: a busy port 8765 (a second client) exited the process | `SystemExit(3)` |
| F-044 | Medium | An embedding library that does not load stopped the start; an error in the background load stopped the gateway | by reading, then by test |
| F-045 | Medium | A result that does not match the tool's own output schema was reported as "the call was not completed" although it ran | the SDK raises after the call |
| F-046 | Medium | `mypy` failed on Linux and macOS (`_winapi.CreateJunction` in a test), so CI could not pass | `mypy --platform linux` |

**Gates after the fixes** (Windows 11):

| Gate | Result |
| --- | --- |
| Tests, Python 3.13 | `1668 passed, 5 skipped`, twice (once with coverage) |
| Tests, Python 3.11 (the oldest supported; first time run) | 1668 passed, 5 skipped |
| Coverage | 90% of the package; `safe_regex.py` 100%, `results.py` 98%, `schema_check.py` 95% |
| `ruff check`, `ruff format --check` | clean |
| `mypy` strict, as win32, linux and darwin, for 3.11 and 3.13 | clean |
| `pip-audit --strict --require-hashes`, `uv lock --check` | no known vulnerabilities; in sync |
| Fuzzers and property tests | 51 of 51 at `FUZZ_EXAMPLES=1500` in 452 s, 0 failures (the first complete run) |
| Built wheel in a clean Python 3.11 environment, driven over stdio and Streamable HTTP by the SDK client (search, allow, deny, traversal, approval, hostile schemas, broken policy edit, probes, metrics, graceful stop, `audit verify`) | 40 of 40 checks |

**Still not verified**, for the same reasons as section 6: Linux and macOS at run time,
the Docker image, the GitHub workflows, a release, a real-agent trial. F-031 (the
unexplained hang) did not recur in this round's full runs. The mutation scores in
docs/testing.md are from before these fixes.

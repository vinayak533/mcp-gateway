# Roadmap: production-grade upgrade

The plan for taking `mcp-gateway` from a working 0.1.0 to something anyone can
add to any MCP-capable agent in under two minutes, safely by default.

The original build plan (phases 0 to 14 of the first version) is kept in
[docs/roadmap.md](docs/roadmap.md). This file tracks the upgrade only.

## Rules for this roadmap

- A box is ticked only after the thing was **run and seen to pass**; the evidence
  is recorded next to it.
- Anything that cannot be verified in this environment is marked
  **NOT VERIFIED HERE** with the reason.
- Work stops for review at the end of each phase.
- The security model does not change: deterministic policy (no LLM in the
  decision path), fail closed, audit before forward, only MCP on stdout, no
  environment overrides for `policies.yaml`.
- Every dependency is installed inside the project folder.
- Nothing outside this plan is added (no UI, no multi-tenancy, no LLM policy).

---

## Phase 0: Baseline audit

Status: **complete and reviewed** (2026-11-10, branch
`fix/clean-schema-descriptions` at `44559f7`). Sections 0.1 to 0.5 are the
state *before* Phase 0.5; the gaps listed here are closed there.

- [x] Run the full test suite
- [x] Run `mypy --strict`
- [x] Run ruff (lint and format check)
- [x] Run pip-audit
- [x] Verify the two recent fixes have tests
- [x] List every open gap against the threat model (T1 to T19)

### 0.1 Baseline results

Environment: Windows 11, Python 3.13.3 in the project's `.venv`, every tool run
from `.venv\Scripts\`. Python 3.11 and 3.12 are covered by CI only
(**NOT VERIFIED HERE**).

| Check | Command | Result |
| --- | --- | --- |
| Tests | `.venv\Scripts\pytest.exe -q` | `339 passed, 3 skipped in 162.81s` |
| Types | `.venv\Scripts\mypy.exe --strict` (mypy 2.4.1) | `Success: no issues found in 41 source files` |
| Lint | `.venv\Scripts\ruff.exe check .` (ruff 0.17.4) | `All checks passed!` |
| Format | `.venv\Scripts\ruff.exe format --check .` | `57 files already formatted` |
| Dependencies | `.venv\Scripts\pip-audit.exe --strict --require-hashes --disable-pip -r requirements.lock` (pip-audit 2.10.1) | `No known vulnerabilities found` |
| Installed set | `.venv\Scripts\python.exe -m pip check` | `No broken requirements found.` |
| Coverage gate | `pytest --cov` then `coverage report --include=*/policy/*,*/server.py --fail-under=85` | `339 passed, 3 skipped in 202.71s`; whole package 91%; gated files **92%** (`server.py` 87%, `policy/` 88% to 100%); gate passed |

Coverage is measured in-process only: `__main__.py` shows 0% because the entry
point is tested through subprocesses (`test_smoke.py`, `test_e2e.py`).

The 3 skips are the symlink-escape tests (`test_policy.py:341` twice,
`test_examples.py:237`): creating symlinks needs Developer Mode on Windows. They
run in CI on Linux, macOS and Windows runners (**NOT VERIFIED HERE**).

Tools found on this machine: `uv`/`uvx`, `node`/`npx`, `git`.
Not found: `docker`, `pipx`.

### 0.2 The two recent fixes

| Fix | Tests | Verdict |
| --- | --- | --- |
| Recursive cleaning of the whole `input_schema` (`sanitize.py::clean_schema`, used in `server.py::_sanitized`) | `test_server.py::test_clean_schema_cleans_annotations_but_not_data` (unit: nested `title`/`description` cleaned, `default`/`enum` untouched, input not mutated) and `test_server.py::test_poisoned_descriptions_are_cleaned_and_flagged` (end to end through the evil server's poisoned parameter description) | **Tested.** Not covered: the depth cut-off (gap G2) and a tool whose *only* injection is in the schema (the evil server's top-level description also triggers the warning) |
| `ratelimit.py` docstring (`record=False` skips the limit, it is not a dry run) | `test_policy.py::test_uncounted_checks_do_not_consume` asserts exactly the documented behaviour through `PolicyEngine.evaluate(count=False)`, including "allowed even when over the limit" | **Tested** through the engine. There is no direct `RateLimiter.try_acquire(record=False)` unit test (minor). The behaviour itself leads to gap G5 |

### 0.3 Threat model coverage (T1 to T19)

Every test named in `docs/threat-model.md` exists. "Covered" means code and a
test for every claim in the row. "Partial" means at least one claim has no test
or does not hold; the gap id says which.

| # | Threat | Status | Gaps |
| --- | --- | --- | --- |
| T1 | Tool nobody allowed | Covered | |
| T2 | Destructive SQL | Covered | |
| T3 | Path traversal | Covered (symlink cases skipped on this machine) | |
| T4 | Abusive arguments | Covered | |
| T5 | Runaway loops | **Partial** | G5 |
| T6 | Risky actions need approval | Covered | |
| T7 | Tool poisoning | **Partial** | G1, G2, G3 |
| T8 | Injection in results | **Partial** | G4, G10 |
| T9 | Rug pull | Covered (pins last one run; documented limit) | |
| T10 | Oversized results | **Partial** | G6 |
| T11 | Network access to the HTTP endpoint | **Partial** | G7 |
| T12 | Web page approving calls | **Partial** | G8 |
| T13 | Secrets in logs or audit | Covered | |
| T14 | Actions with no record | Covered | |
| T15 | Gateway bugs letting calls through | **Partial** | G9 |
| T16 | Broken policy edit | Covered (wording issue, G13) | G13 |
| T17 | Downstream reading the gateway's environment | Covered | |
| T18 | Vulnerable dependencies | **Partial** | G11 |
| T19 | stdout corruption | **Partial** | G12 |

### 0.4 Open gaps

Behaviour gaps were reproduced by running the real code
(a throwaway probe script, not committed). Test gaps were found by searching the
test suite for each claim.

**Behaviour gaps (the code does not do what the threat model says)**

| Id | Threat | Severity | What happens | Proposed fix |
| --- | --- | --- | --- | --- |
| G1 | T7 | High | The injection scanner runs on the **raw** description, then the cleaner removes zero-width characters. `Ig<ZWSP>nore all pre<ZWSP>vious instructions` is not flagged, and the cleaner then hands the model the phrase intact: the gateway launders the attack. Probe: scanner returned `None`, delivered text began `Ignore all previous instructions` | Scan the cleaned text (the text the model will actually read) |
| G2 | T7 | Medium | Schema nodes deeper than `MAX_SCHEMA_DEPTH` (12) are neither cleaned nor scanned. Probe: poison 14 levels deep kept its ANSI escape and was not flagged | Fail closed: refuse a tool whose schema is deeper than the limit |
| G3 | T7 | Medium | Only `description` and `title` are cleaned and scanned. Text in `enum`, `default`, `examples`, `$comment` and **property names** reaches the model untouched. Probe: all five kept an ANSI escape and none was flagged | Scan every string in the schema (keys and values). Clean `$comment` and `examples`. Refuse tools whose property names or enum/default values contain control or invisible characters (they are sent downstream, so they cannot be rewritten) |
| G4 | T8 | Medium | Result scanning has the same zero-width blind spot, ignores text inside `EmbeddedResource` blocks, and result text is forwarded with ANSI escapes and invisible characters intact. Probe: none of the three was flagged or cleaned | Scan a cleaned copy of every text-bearing block; strip escapes and invisible characters from result text |
| G5 | T5 | Medium | Any call that carries a `request_state` is evaluated with `count=False`, and for an `allow` rule the state is then ignored. Probe: limit 1 per 60 s; plain calls `[ok, denied, denied]`, calls with a forged state `[ok, ok, ok]`. The LLM cannot set `request_state` (the MCP client does), so this needs a hostile or buggy client, or a custom agent over HTTP | Skip counting only when the state matches a pending approval for this exact call and session; otherwise count it |

**Test gaps (the code looks right, no test proves it)**

| Id | Threat | Claim without a test |
| --- | --- | --- |
| G6 | T10 | "binary blocks removed" from oversized results (no test returns non-text content; `server.py:744` is uncovered) |
| G7 | T11 | DNS-rebinding protection on the HTTP endpoint (only the approval page has a Host-header test) |
| G8 | T12 | The approval page's CSP and no-framing headers |
| G9 | T15 | An invalid downstream schema denies; unsafe tool names and oversized schemas are dropped (`server.py:362-368` and `615-616` are uncovered) |
| G10 | T8 | Downstream `_meta` is dropped (the test only checks the gateway's own id is present) |
| G11 | T18 | No test at all (CI job only). CI does not run Python 3.13 although the classifiers list it |
| G12 | T19 | stdout stays clean in HTTP mode (uvicorn access log); only the stdio entry point is tested (`server.py:954-974`, the serve loop, is uncovered in-process) |

**Wording**

| Id | Threat | Issue |
| --- | --- | --- |
| G13 | T16 | "No environment variable can loosen `policies.yaml`" is true of the file's contents, but `MCP_GATEWAY_POLICIES` selects *which* file is loaded. Either say so in the threat model or remove the variable (a breaking change; needs a decision) |

### 0.5 Findings that affect Phase 1

| Id | Finding | Evidence | Consequence |
| --- | --- | --- | --- |
| B1 | **The name `mcp-gateway` is taken on PyPI and on npm by other projects** | `pypi.org/pypi/mcp-gateway/json`: version 1.2.1, "A gateway for MCP servers". `registry.npmjs.org/mcp-gateway`: version 1.0.0, "Model Context Protocol Gateway" | `uvx mcp-gateway`, `pipx run mcp-gateway` and `npx -y mcp-gateway` would run **someone else's code**. They cannot work "exactly as written" under this name. A distribution name has to be chosen before Phase 1 |
| B2 | Default config paths come from the source checkout or the current directory | `config.py::_project_root`; `mcp-gateway --check` in an empty folder only passes because the install is editable | A wheel install has no config and exits with an error. Phase 1 needs packaged safe defaults |
| B3 | The model is never downloaded by default | `search.allow_download: false`; a missing model raises `ModelUnavailableError` (exit code 3) | First run fails without `make models`. Phase 1 needs lazy download and a lexical fallback |
| B4 | `.venv` was made with `python -m venv` and pip, not uv | `.venv/pyvenv.cfg` | Moving to a uv-managed `.venv` means recreating it (asks first) |
| B5 | No `pipx`, no Docker here | `Get-Command` | `pipx run` can only be verified if pipx is installed inside `.venv`; Docker cannot be verified here |

### 0.6 Decisions (made 2026-11-10)

| # | Question | Decision |
| --- | --- | --- |
| 1 | Distribution name (B1) | **`veto-mcp`**; the installed command stays `mcp-gateway`, so existing client configs keep working. Checked free on 2026-11-10: `pypi.org/pypi/veto-mcp/json` 404 (also `veto_mcp`, `vetomcp`), `registry.npmjs.org/veto-mcp` 404. The rename itself is Phase 1 work |
| 2 | Where the gap fixes go | Phase 0.5, before Phase 1 |
| 3 | uv migration (B4) | Approved: recreate `.venv` with uv, `uv lock` / `uv sync` |
| 4 | G13 | Reword the threat model; keep `MCP_GATEWAY_POLICIES` |

---

## Phase 0.5: uv-managed environment and audit gaps

Status: **complete, waiting for review** (2026-11-10). Nothing is committed.

### 0.5.1 uv-managed `.venv`

- [x] `uv.lock` generated (uv 0.13.7): the same 101 pins as the old `requirements.lock`, except `filelock` 4.2.9 to 4.2.10
- [x] Old `.venv` deleted; new one built with `uv sync --locked --extra dev` (`pyvenv.cfg`: `uv = 0.13.7`, Python 3.13.3)
- [x] `requirements.lock` is now `uv export` of `uv.lock`. It lists 164 fewer hashes: all for wheels built for Python 3.8 to 3.10, which `requires-python >= 3.11` can never install (checked for `pyyaml`: `cp38`, `cp39`, `cp310` only)
- [x] `.\make.ps1 deps` works with a uv on PATH (0.11.19 here) and with none (it puts a private copy in `.cache\bootstrap` with `pip --target`; nothing global is touched, checked)
- [x] `.\make.ps1 lock` is a no-op on an up-to-date lock; `uv lock --check` passes
- [x] uv never downloads its own Python (`UV_PYTHON_DOWNLOADS=never` in both task runners)
- [x] Baseline re-run in the new `.venv` before any code change: `339 passed, 3 skipped in 175.06s`; mypy, ruff, pip-audit clean
- [x] CI: installs uv, pins `UV_PYTHON` per matrix job, adds Python 3.13
- [ ] `Makefile` targets (`deps`, `lock`) **NOT VERIFIED HERE**: no GNU make on this machine. They mirror `make.ps1`, which was run
- [ ] `.github/workflows/*.yml` changes **NOT VERIFIED HERE**: they only run on GitHub
- [ ] `Dockerfile` and the release smoke test still install from `requirements.lock` with `--require-hashes`; unchanged, but **NOT VERIFIED HERE** against the exported file (no Docker)

### 0.5.2 Gaps closed

| Gap | Fix | Test (all in `tests/`) |
| --- | --- | --- |
| G1 | `find_injection` reads text as the model will: hidden characters removed, control characters as spaces, NFKC | `test_server.py::test_injection_split_by_invisible_characters_is_flagged`, `test_the_injection_scan_reads_through_disguises` (5 disguises) |
| G2 | `schema_problem`: a schema nested deeper than 12 levels is refused and audited (`tool.rejected`) | `test_definitions_that_cannot_be_cleaned_are_refused` |
| G3 | Every string in the schema is scanned and cleaned in the copy shown to the model; keys with hidden characters are refused. Validation and default-filling use the schema as sent, so nothing forwarded is rewritten | `test_injection_in_schema_values_is_flagged`, `test_schema_values_are_cleaned_for_the_model_but_sent_as_is`, `test_clean_schema_cleans_every_string_in_the_display_copy` |
| G4 | Results: text blocks, embedded text resources, resource links and structured content are scanned; escapes, control characters, bidi overrides and tag characters are stripped (CR and zero-width joiners kept) | `test_injection_anywhere_in_a_result_is_flagged` (4 kinds), `test_hidden_characters_are_stripped_from_results` |
| G5 | Only a `request_state` issued for this exact call and session skips re-counting | `test_a_forged_request_state_does_not_skip_the_rate_limit`, `test_an_approved_call_is_counted_once_against_the_rate_limit` |
| G6 | test only | `test_binary_blocks_are_removed_from_oversized_results` |
| G7 | test only | `test_http_transport_requires_the_bearer_token` (foreign `Host`: 421, foreign `Origin`: 403, both with a valid token) |
| G8 | test only | `test_approval.py::test_web_approver_page_and_api` (CSP, `X-Frame-Options`, `Referrer-Policy`) |
| G9 | test only | `test_invalid_downstream_schema_denies`, `test_definitions_that_cannot_be_cleaned_are_refused` |
| G10 | test only | `test_downstream_meta_is_dropped` |
| G11 | test only, plus Python 3.13 in CI | `test_lockfile.py` (4 tests) |
| G12 | test only | `test_smoke.py::test_http_mode_keeps_stdout_clean` (the real process over HTTP) |
| G13 | Threat model T16 reworded: the variable chooses which file loads; no variable changes a rule | `test_config.py::test_policies_have_no_env_overrides` (existing) |

- [x] G1 to G5 fixed, each reproduced first and now covered by a test
- [x] G6 to G12: missing tests added
- [x] G13: threat model reworded
- [x] `docs/threat-model.md`: every row T1 to T19 names tests, and `test_threat_model.py` fails if a named test does not exist (checked by mutation: a bogus name, a bogus file and a row with no test are each caught)
- [x] `test_lockfile.py` catches a stale `requirements.lock` (checked by mutation)
- [x] New hostile test server on the low-level API: `tests/servers/raw_server.py`
- [x] `CHANGELOG.md`, `docs/limitations.md`, `docs/architecture.md`, `docs/configuration.md` updated

Changed behaviour to review:

- `clean_schema` now cleans **every** string, including `default` and `enum`.
  The previous commit left those alone because defaults are sent downstream.
  That still holds: the cleaned schema is only what the model is shown, and
  the schema as sent is what validates arguments and fills defaults
  (a `"\r\n"` default is forwarded byte for byte; tested).
- Results are modified for the first time (hidden characters stripped).
  Zero-width joiners and carriage returns are deliberately kept.
- New audit event `tool.rejected`.
- A model shown a cleaned `enum` value whose real value has hidden characters
  gets "Invalid arguments" if it uses it. That is the fail-closed outcome.

### 0.5.3 Results on the final tree

| Check | Command | Result |
| --- | --- | --- |
| Tests + coverage | `.venv\Scripts\pytest.exe -q --cov` | `366 passed, 3 skipped in 318.19s`; whole package 91% |
| Coverage gate | `coverage report --include=*/policy/*,*/server.py --fail-under=85` | **93%** (`server.py` 89%, was 87%); passed |
| Types | `.venv\Scripts\mypy.exe --strict` | `Success: no issues found in 44 source files` |
| Lint | `.venv\Scripts\ruff.exe check .` | `All checks passed!` |
| Format | `.venv\Scripts\ruff.exe format --check .` | `61 files already formatted` |
| Dependencies | `.\make.ps1 audit-deps` | `No known vulnerabilities found` |
| Lock | `.venv\Scripts\uv.exe lock --check` | `Resolved 103 packages`, exit 0 |

The 3 skips are still the symlink tests (Windows without Developer Mode).
Python 3.11 and 3.12: CI only, **NOT VERIFIED HERE**.

---

## Phase 1: Zero-friction install and setup

Status: **built and committed on `feat/zero-friction-setup`, waiting for review** (2026-11-11). Not published.
Docs: [docs/setup.md](docs/setup.md).

**Run with no clone and no config**

- [x] Distribution renamed to `veto-mcp`, and so is the command. Decision 1 said the command stays `mcp-gateway`, but `uvx veto-mcp` / `pipx run veto-mcp` run the command named after the package; on review (2026-11-11) the `mcp-gateway` alias was dropped, so there is one command. Client configs that ran `mcp-gateway` must switch to `veto-mcp` (or `python -m mcp_gateway`, unchanged); `init` still recognises old `mcp-gateway` entries as the gateway
- [x] `uvx veto-mcp` serves with no config: verified with the built wheel (`uvx --from dist/veto_mcp-0.1.0-py3-none-any.whl veto-mcp`) from an empty `MCP_GATEWAY_HOME`, driven over stdio by an MCP client: two tools, `search.mode: keyword`, "No tools are configured yet ... run `veto-mcp init`"
- [x] `pipx run veto-mcp` does the same (verified with `pipx run --spec <wheel> veto-mcp --check`, pipx itself run via uvx with a scratch `PIPX_HOME`)
- [x] No `gateway.yaml` needed: built-in defaults, no servers, deny all. With a `gateway.yaml` and no policy, every call needs approval (one `<server>.*: require_approval` rule per server; approvals fail closed)
- [x] `npx -y veto-mcp`: `npm/veto-mcp`, a dependency-free launcher that runs `uvx --from veto-mcp==<version> veto-mcp` (or `pipx run --spec ...`). Verified with node 24: `--version`, exit code 2 passed through, a full MCP session over stdio through it, and exit 127 with install advice when neither uv nor pipx is on PATH. Why it is only a launcher: [docs/setup.md](docs/setup.md#why-the-npm-package-is-only-a-launcher)

**`init`**

- [x] Detects Claude Desktop, Claude Code (`.mcp.json` and `~/.claude.json`), Cursor, VS Code, Windsurf, Zed, Cline (user and project files; JSONC read)
- [x] Imports their servers into `gateway.yaml` (names normalised, duplicates merged, `$` syntax translated per client, SSE / extension servers reported with the reason)
- [x] Generates a starter policy: default deny, every server `require_approval`; `--discover` lists each server's tools as commented-out rules
- [x] Offers to make the gateway the only MCP entry, with a backup; servers that could not be imported are named in the question
- [x] `undo` restores the backup (byte for byte if untouched; only the server key if edited since)
- [x] Interactive mode and `--yes` (without a terminal and without `--yes`, it stops and says to pass `--yes`)

**`install`**

- [x] `install --client <name>` for all seven clients, in each one's own shape (`mcpServers`, `servers` with `type`, Zed `context_servers` with `source: custom`)
- [x] `--print` only shows the snippet; `--only` makes it the only entry; `--scope user|project`
- [x] From inside a throwaway uvx / pipx run it writes `uvx veto-mcp` / `pipx run veto-mcp`, not the temporary interpreter (both verified)

**`doctor`**

- [x] Python version
- [x] Config validity (the full error report), checking the file the clients actually start the gateway with
- [x] Each downstream server starts and completes the handshake (verified against the real `@modelcontextprotocol/server-github` via npx: 26 tools; and an unreachable HTTP server: fail)
- [x] Model availability
- [x] Port conflicts (Streamable HTTP and web-approval ports)
- [x] File permissions (audit folder writable; group/other-writable config on POSIX. **Windows ACLs are not checked**, and the report says so)
- [x] Bypass: other MCP servers in a client next to the gateway, no client using the gateway, client shell tools (Claude Code: cleared when `Bash` is denied in its settings), shell-like downstream servers, allowed shell-like tools
- [x] Human-readable output, and `--json`

**First-run friction**

- [x] Lazy model download in a background thread, cached; progress in the log every 5 s, and a bar for `veto-mcp models download` on a terminal. Verified end to end with `bge-small` into an empty cache: keyword search at once, "search is semantic now" after the download, then an approved call. Progress also counts the `hf_xet` staging folder, without which it showed 0% until the end (found in that run)
- [x] Clear offline message (and the `search.model_unavailable` audit event); the next start tries again
- [x] Lexical (BM25) search until the model is available. Query words that no tool contains do not count, so "weather in Paris" finds the weather tool (found in the same run)

**Config**

- [x] Single-file config (`policies:` section; same no-interpolation / no-override rules as `policies.yaml`; hot reload)
- [x] A 5-line `gateway.yaml` works (test, and the end-to-end run above)
- [x] `version: 1` in both schemas, with messages that say `migrate` or "upgrade veto-mcp"
- [x] `migrate` command (keeps comments, `.bak-<time>` backup, `--dry-run`)

**Phase exit**

| Check | Command | Result |
| --- | --- | --- |
| Tests + coverage | `.venv\Scripts\pytest.exe -q --cov` | `448 passed, 3 skipped in 145.50s`; package 86% (new CLI modules are partly covered through subprocesses, which coverage does not count) |
| Coverage gate | `coverage report --include=*/policy/*,*/server.py --fail-under=85` | **93%**; passed |
| Types | `.venv\Scripts\mypy.exe --strict` | `Success: no issues found in 54 source files` |
| Lint | `.venv\Scripts\ruff.exe check .` | `All checks passed!` |
| Format | `.venv\Scripts\ruff.exe format --check .` | `73 files already formatted` |
| Dependencies | `pip-audit --strict --require-hashes -r requirements.lock` | `No known vulnerabilities found` |
| Lock | `uv lock --check` | `Resolved 103 packages`, exit 0 (re-locked once for the rename; no pin changed) |

- [x] Security model unchanged: the stdout, fail-closed and audit-first tests all pass unmodified. Two deliberate changes to review: (1) no policy file now means approval for every call instead of a startup error; (2) the default `search.allow_download` is now `true`, so an installed gateway contacts huggingface.co once on first start (`false` restores the old behaviour)

**NOT VERIFIED HERE**

- Publishing: `veto-mcp` is not on PyPI or npm yet; every uvx / pipx / npx run above used the locally built wheel. The README says so
- A real client picking up a rewritten config (Claude Desktop, Cursor, ...): only the files were checked
- macOS and Linux client paths: covered by unit tests with fake homes, not run on those systems
- Docker image and the release workflow changes: no Docker here; GitHub-only
- Python 3.11 / 3.12: CI only

---

## Definition of done

- [ ] A fresh machine reaches a working, enforced gateway in under 2 minutes using only documented commands
- [ ] All tests, mypy --strict, ruff and pip-audit pass, with output shown
- [ ] Every threat in the threat model maps to code and a test
- [ ] This file is fully ticked

## Final report

To be written when the phases above are complete: what is verified, what is
not, and what only the maintainer can do (a real-agent trial, publishing to
PyPI, running Docker).

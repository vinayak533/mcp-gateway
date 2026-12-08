# Testing: how the firewall is proven

Example tests show that the attacks someone thought of are stopped. This page
covers the rest: tests that state what must hold for *every* input, tools that
search for the input that breaks it, and checks that the tests themselves
catch real bugs.

| What | Where | Runs |
| --- | --- | --- |
| Unit, integration and end-to-end tests | `tests/` | every push and PR (`make test`) |
| Property tests | `tests/test_properties_*.py` | every push and PR, 200 examples per test |
| Bypass corpus | `bypass-corpus/`, `tests/test_bypass_corpus.py` | every push and PR, and every local commit (pre-commit hook) |
| Invariant tests | `tests/test_invariants.py` | every push and PR |
| Policy-test action, end to end | `actions/policy-test`, `.github/workflows/policy-test-action.yml` | every push, and PRs that touch it, the gateway or the examples; Linux, macOS, Windows, plus a broken policy that must fail |
| Helm chart | `deploy/helm/mcp-gateway-guard`, `.github/workflows/helm.yml`, `tests/test_helm_chart.py` | helm lint, helm template + kubeconform and refused values on PRs that touch the chart or the image; a kind install that waits for `/readyz` and calls `search_tools`; the unit tests run everywhere |
| Agent framework examples | `examples/agents/`, `tests/test_agent_examples.py` | the unit tests check the examples' gateway config, pins, timeouts, docs links and that no key is in them; running the examples (stdio and HTTP, `--fake`) is manual, with the commands in each README |
| Fuzzers | `tests/fuzz/` | every push and PR (200 examples); nightly on Linux and Windows (20,000) |
| Mutation testing | `policy/`, `make mutate` | weekly on Linux, fails below a minimum score |
| Search eval and benchmarks | `evals/`, `benchmarks/` | by hand (`make eval-search`, `make bench`) |

## How many tests

**2455 test cases from 821 test functions** (2026-12-08, Windows).
Parametrization accounts for the difference: 122 of the functions run once per
parameter set and produce 1763 of the cases. The count includes:

- the **519 cases of the bypass corpus**, one test case each, plus 3 tests
  that check the corpus itself;
- **55 Hypothesis tests**: 48 property tests, 6 fuzzers and 1 invariant
  property. Each counts as one test case, but every run tries up to 200
  generated inputs per test, and the nightly fuzz job gives the fuzzers and
  property tests up to 20,000;
- the 5 tests marked `model`, which skip when the embedding model has not been
  downloaded (CI sets `MCP_GATEWAY_REQUIRE_MODEL=1`, so there they fail
  instead).

**How the count is measured.** From the repository root, with the project's
environment:

```bash
.venv/bin/pytest --collect-only -q    # Windows: .venv\Scripts\pytest --collect-only -q
```

The last line it prints is the count: `2455 tests collected`. No marker is
deselected by default, so this collects everything `make test` runs: the
`model` tests, the fuzzers in `tests/fuzz/` and the end-to-end tests. A test
that is skipped on some systems (`skipif`) is still collected and counted.

## Property tests

[Hypothesis](https://hypothesis.readthedocs.io) generates inputs, looks for one
that breaks the stated property, and shrinks it to the smallest example. Its
example database (`.cache/hypothesis`) replays every failure it has found on
later runs. Profiles (`HYPOTHESIS_PROFILE`): `default` (200 examples), `fuzz`
(`FUZZ_EXAMPLES`, 20,000 by default), `mutation` (40, fixed seed, no database).

**Sanitizers** (`test_properties_sanitize.py`)

- `clean_text` leaves no control, format, private-use or surrogate character
  and no terminal escape. It only deletes, never rewrites, is idempotent, and
  keeps plain text as it is.
- `clean_result_text` removes what disguises text (escapes, controls, bidi
  overrides, tag characters) and keeps what real text needs (CRLF, zero-width
  joiners, non-Latin scripts).
- An injection phrase disguised with odd case, odd whitespace, invisible
  characters, escapes inside words or fullwidth letters is still found, both
  in the raw text and after either cleaner.
- End to end through `process_result`: if any string the model will read
  (text blocks, embedded resources, structured content) reads as an injection,
  the result is flagged. With `strip`, no such string is left. The model's
  reading is computed independently of the gateway's code.
- `clean_schema` never rewrites data (`enum`, `default`), only prose. A schema
  is refused exactly when its data hides something.
- The definition fingerprint ignores key order and changes on every visible
  change.
- The injection scan, with look-alike folding and decoding, returns for any
  text and never raises (`test_confusables.py`).

**Arguments, paths, the engine** (`test_properties_policy.py`)

- `minimum` / `maximum` are exact bounds. NaN and infinity never pass.
  Booleans are not numbers (`True == 1` in Python). An int matches the equal
  float.
- `pattern` must match the whole value (a trailing newline fails). A pattern
  never passes a non-string. `max_length` is exact. Missing and null are
  handled as documented.
- Paths: plain relative and absolute paths inside are allowed. A sibling
  folder sharing a name prefix (`allowed-evil`) never is. A `..` segment is
  always denied, in ASCII or Unicode look-alikes, even when it would resolve
  back inside. So are percent escapes and hidden characters. Whatever passes
  resolves inside, by an independent check.
- The engine never raises. No rule means deny. A deny rule denies whatever the
  arguments. An exact rule beats the server wildcard. Adding a constraint never
  widens what a rule allows (monotonicity). `explain` always agrees with
  `evaluate`. Evaluation is deterministic.
- Rate limits: no window ever holds more than `max_calls`. An unrecorded call
  uses no budget.

## Fuzzing

The rules are only as good as their agreement with what runs after them, so
each fuzzer checks the rule against an independent oracle.

**SQL** (`tests/fuzz/test_fuzz_sql.py`). Inputs come from a small SQL
grammar (nested SELECTs, CTEs, compound queries, writes where SQLite accepts
them, dangerous functions under every quoting), from token-level mutations of
benign and hostile seed queries, from token soup, and from raw text. About a
third of the grammar's queries pass the rule, so the oracle sees plenty. Every
query the rule allows for a `select`-only sqlite rule is prepared by a real
SQLite connection whose **authorizer** records each action. Any write, attach,
pragma, transaction, dangerous function call, or a second statement is a
parser differential: sqlglot and SQLite read the query differently. Also: the
rule never raises and is deterministic; allowlist mode never allows what
denylist mode denies; allowing more statement kinds never denies a SELECT.

**Paths** (`tests/fuzz/test_fuzz_paths.py`). Hostile paths are built from
pieces: `..` in many spellings, percent escapes, fullwidth dots and slashes,
`~`, device names, drive letters, UNC prefixes, alternate data streams,
trailing dots and spaces, hidden characters. They are sometimes made absolute
under the allowed folder, its prefix-sharing sibling, or the sandbox root. For
every path the rule allows, each way a server might read it must still land
inside: as is, NFKC-folded, percent-decoded once or twice, with `\` as `/`,
with trailing dots stripped as Windows does, with `~` expanded, with leading
slashes dropped.

Results so far: 80,000 SQL queries (4 properties × 20,000) and 40,000 paths
(2 × 20,000) on Windows, with no counterexample. The nightly job adds Linux
and keeps any failure it finds as an artifact.

## Bypass corpus

`bypass-corpus/` holds attack payloads with the verdict each must get, plus
cases that must stay allowed, so a firewall that refuses everything fails too.
See [its README](../bypass-corpus/README.md) for the format, and
[CONTRIBUTING.md](../bypass-corpus/CONTRIBUTING.md) to add a case. Bypasses that
get through are reported privately: [SECURITY.md](../SECURITY.md#bypass-challenge).

| file | cases | attacks | must stay allowed |
| --- | --- | --- | --- |
| `sql.yaml` | 134 | 114 | 20 |
| `paths.yaml` | 104 | 82 | 22 |
| `arguments.yaml` | 39 | 32 | 7 |
| `tools.yaml` | 27 | 24 | 3 |
| `injection.yaml` | 56 | 43 | 13 |
| `taint.yaml` (call sequences) | 39 | 34 | 5 |
| `identity.yaml` (tokens and principals) | 64 | 58 | 6 |
| `audit.yaml` (tampering after signed checkpoints) | 18 | 15 | 3 |
| `approvals.yaml` (the team-mode approval page) | 38 | 34 | 4 |
| **all nine** | **519** | **436** | **83** |

A case can also pin the *check* that must decide it and a phrase of the
*reason*. A UNC path must be refused by the UNC check, before anything
resolves it: resolving `\\server\share` makes Windows connect to that server.
The verdict alone would not show if that step went missing, since a later
check also denies the path.

### False positives of the injection scan

`evals/injection_false_positives.py` runs the injection scan over text that
should be clean: the 1,135 tool documents of the search eval (the 35 real
tools, their distractors and 1,100 synthetic look-alikes, as the index reads
them) and the 406 paragraphs of `README.md` and `docs/*.md`, leaving out the
pages that quote attacks on purpose (threat model, limitations, testing,
comparison).

| text | scanned | flagged before 2.5 | flagged after 2.5 |
| --- | --- | --- | --- |
| tool documents | 1,135 | 0 | 0 |
| doc paragraphs | 406 | 4 | 4 |

The four flagged paragraphs (three in `docs/agents.md`, one in `README.md`)
name the phrase "system prompt" while explaining the scan itself. Folding
look-alike letters and decoding base64 and hex added no flag: the same four,
0 of 1,541 texts newly flagged. The catalog is English and the doc
paragraphs are prose, so this measures little about other languages or
about tools whose descriptions carry long identifiers; the corpus pins the
clean cases that matter there (Russian, Greek and French prose, hashes,
UUIDs, harmless base64).

## Invariants

`tests/test_invariants.py` drives a real gateway (the three example servers
over stdio) through a seeded random walk of 160 mixed calls per seed. The walk
includes allowed calls, policy denials, schema errors, unknown and malformed
tool names, oversized arguments, approvals given and refused at random, and
an audit log that fails at random (as a full disk would). A spy on the
downstream connection checks:

1. **No forward without an audit entry.** At the moment a call leaves the
   gateway, its `forward` entry is already in the log. If the log cannot be
   written, nothing is forwarded and nothing is logged.
2. **An error never forwards.** Every refused status (`denied`,
   `invalid_arguments`, `too_large`, `not_found`, `approval_*`,
   `audit_unavailable`, ...) reached no server, and every forwarded status
   reached exactly one.
3. **A policy reload keeps rate counters.** Through the gateway: after a
   budget is spent, an edit, a broken edit and a higher limit each leave it
   spent (the higher limit grants only the difference). As a property:
   calls interleaved with good and broken reloads get exactly the verdicts
   they would get with no reloads.

The spy records violations instead of raising them. An assertion raised inside
the downstream call runs on the gateway's stack, where an `except Exception`
could swallow it. Two deliberately injected bugs (forwarding before the audit
write, forwarding a denied call) both fail these tests.

## Mutation testing

A mutant is a copy of `policy/` with one small change: an operator flipped, a
constant moved by one, a string changed, a line removed. If no test fails, the
tests do not check that piece of code. `make mutate` runs mutmut 3 over
`src/mcp_gateway/policy/` (Linux and macOS: it forks for every mutant), and the
weekly CI job fails below `MUTATION_MIN` (80%).

**Score here** (2026-11-23, Windows): mutmut 3 does not start on Windows, so
mutmut 2.5.1's mutation engine (the same operators) was driven over ten
isolated copies of the repository, each mutant tested with the suites that
exercise its file (`pytest -x`). The firewall modules, the ones on the
decision path:

| module | mutants | killed | survived | score |
| --- | --- | --- | --- | --- |
| `arguments.py` | 48 | 46 | 2 | 95.8% |
| `engine.py` | 197 | 181 | 16 | 91.9% |
| `models.py` | 265 | 195 | 70 | 73.6% |
| `paths.py` | 116 | 92 | 24 | 79.3% |
| `ratelimit.py` | 36 | 28 | 8 | 77.8% |
| `sql.py` | 106 | 80 | 26 | 75.5% |
| `sql_catalog.py` | 393 | 393 | 0 | 100.0% |
| `store.py` | 54 | 33 | 21 | 61.1% |
| **all eight** | **1215** | **1048** | **167** | **86.3%** |

Of the 167 survivors, 80 change only the words of a message; with those set
aside the score is 92.3%.

The authoring tools in `policy/` (`suggest.py`, `templates.py`, `testing.py`:
they write and test policies, they decide nothing) were not finished here
(128 of 813 mutants, in `suggest.py`); CI's weekly job covers them.

**What the survivors were.** The first pass scored 65.3% (771 of 1180 counted). Reading every
survivor showed three kinds:

- *Words.* A denial's reason, a `policy explain` step, a rate-limit budget: no
  test held their exact text, so a deny rule could have said "needs human
  approval" and every test passed. `tests/test_policy_messages.py` now pins
  them.
- *Catalog entries.* Misspelling one dangerous-function name in
  `sql_catalog.py` silently re-allowed that function. `tests/test_sql_catalog.py`
  checks every entry for its effect, and found five allowlist entries already
  dead (sqlglot 30 parses `char()`, `format()`, `hex()`, `json_type()` and
  `split_part()` into classes of their own).
- *Layers that cover for each other.* The path rule checks a path as written
  and NFKC-folded; turning `raw or folded` into `and` survived because a later
  check denied the same path. `tests/test_policy_edges.py` now pins each
  reading on its own.

What still survives is mostly equivalent: `Field(None, description=...)`
turned into `None` (only the schema's description changes), `@classmethod`
removed from a pydantic validator, `split(".", 1)[0]` turned into
`split(".", 2)[0]`, the prune interval of the rate limiter's bookkeeping, and
defaults pydantic never validates.

## What this phase found

- **A real bypass.** An injection phrase in a result's *structured content*
  went unflagged when its words were separated by a newline or tab. The scan
  read the JSON text, where that newline is the two characters `\n`. A
  property test found it, and Hypothesis shrank it to `{"note": " system\nprompt "}`.
  The scan now reads each decoded string. Three corpus cases pin it.
- **A second real bypass, in the path rule.** The fuzzer's NFKC reading of
  `U+FE68` (small reverse solidus) is `\`: the drive root. The rule checked
  `..` and `~` on the folded form but resolved only the raw form, where the
  character is an ordinary name character. So fullwidth or small slashes
  could spell an absolute path for a server that normalises. Both readings
  must now resolve inside. Three corpus cases pin it.
- **A wrong oracle.** The fuzzer's first Windows reading stripped `.` from
  `./` and read the drive root. Windows never strips the `.` and `..` segments,
  and the path rule exempts them too. The oracle now strips names only.
- **Eval data that lied.** Two descriptions in `evals/tool_search.yaml` had an
  unquoted comma, which YAML read as the end of the value. The eval had been
  scoring truncated descriptions. The loader now refuses such entries.
- **A test that could not fail.** The first version of the invariant spy
  raised inside the downstream call, where gateway code could swallow it. An
  injected bug passed. Fixed as described above.
- **A broken measuring tool.** Mutation testing first reported mutants that
  cannot survive (a `TypeError` at import time) as survivors. In-place edits
  that keep a file's size within the same second leave Python's `.pyc` cache
  looking valid, so the old code ran. Runs now disable bytecode caching.

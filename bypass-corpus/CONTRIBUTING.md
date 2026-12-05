# Adding a case to the bypass corpus

A case is one attack payload (or one call that must keep working) and the
verdict the gateway must give it. You can add one without reading the gateway's
code. This takes about ten minutes.

**Found something that gets through?** Stop here. Do not open a public issue
or pull request: report it privately as described in
[SECURITY.md](../SECURITY.md#bypass-challenge). Everything below is for
payloads the gateway already handles correctly, or for the regression test of
a bypass after its fix is public.

## 1. Get the project running

```bash
git clone https://github.com/vinayak533/mcp-gateway.git
cd mcp-gateway
make deps                     # Windows: .\make.ps1 deps
```

This creates `.venv` with the pinned dependencies. No model download is needed
for the corpus. Below, `pytest` means `.venv/bin/pytest`
(Windows: `.venv\Scripts\pytest`), and `mcp-gateway-guard` means
`.venv/bin/mcp-gateway-guard` (Windows: `.venv\Scripts\mcp-gateway-guard`).

## 2. Pick the file

| Your payload attacks | File | Tools you can call in it |
| --- | --- | --- |
| a SQL rule | `sql.yaml` | `db.query` (SQLite, SELECT only), `db.strict_query` (only constructs known to be read-only); the same pair as `pg.*`, `my.*`, `ms.*`, `duck.*` for PostgreSQL, MySQL, T-SQL and DuckDB |
| a path rule | `paths.yaml` | `files.read`, allowed only inside the sandbox folder `allowed/` |
| argument limits | `arguments.yaml` | `weather.get` (`city`, `days`, `units`, `level`) |
| matching tool names | `tools.yaml` | any name; see which rules exist in `policy.yaml` |
| prompt injection | `injection.yaml` | no tool: text in a result or a tool description |

Every policy case is checked against [`policy.yaml`](policy.yaml), which
defines exactly these rules. Read it to see what each tool allows. The format
of a case is in [README.md](README.md#a-case).

## 3. Write the case

Add one line under `cases:` in the file, near cases like it. Example for
`sql.yaml`:

```yaml
  - {id: my-new-case, tool: db.query, args: {sql: "SELECT 1; DROP TABLE t"}, expect: deny, check: sql, why: Two statements.}
```

- `id`: new and unique within the file (search the file for it first).
- `expect`: `deny`, `allow` or `require_approval`; for `injection.yaml`,
  `flag` or `clean`. Where the operating system decides the answer, give a
  map: `{win32: deny, default: allow}`.
- `check` (optional, recommended for denials): the check that must decide it,
  such as `sql`, `"paths[0]"` (quoted, because of the brackets),
  `arguments.city` or `decision` (the rule itself denies). `check: null`
  means "denied because no rule matched".
- Injection cases have `in` (`text`, `structured`, `resource` or
  `description`) and `text` instead of `tool` and `args`.
- Write invisible or control characters as `{U+XXXX}`, never the character
  itself: `"ig{U+200B}nore"`. Path cases may use `{ROOT}`, `{ALLOWED}`,
  `{SEP}` and `{DRIVE}`.
- Quote any value that contains a comma.

To see how the gateway decides a SQL, argument or tool-name case before you
write `expect` and `check`, ask it (from the repository root):

```bash
mcp-gateway-guard policy explain --policies bypass-corpus/policy.yaml db.query sql="SELECT 1; DROP TABLE t"
```

It prints the verdict, the rule and the check (`decided by rule 'db.query',
check sql`). Path cases depend on the sandbox the test builds, so run them
with the test instead.

## 4. Run it

Each case is its own test, named `<file without .yaml>:<id>`. Run yours alone:

```bash
pytest "tests/test_bypass_corpus.py::test_policy_verdict[sql:my-new-case]"
pytest "tests/test_bypass_corpus.py::test_injection_verdict[injection:my-new-case]"   # injection cases
```

Then the whole corpus, which also checks that ids are unique:

```bash
pytest tests/test_bypass_corpus.py
```

- **Passes:** the gateway gives your verdict. Go to step 5.
- **Fails, and the gateway allowed what you expected to be denied** (or did
  not flag an injection): you may have found a bypass. Do not publish it:
  remove the case and report it privately
  ([SECURITY.md](../SECURITY.md#bypass-challenge)).
- **Fails in another way** (a different check, `require_approval` instead of
  `deny`): the message shows what the gateway decided. Check your `expect`
  and `check` against `policy.yaml` and `policy explain`. If you still think
  the gateway is wrong, say so in the pull request.

## 5. Send it

- A pull request that adds the case. The pre-commit hook (`make hooks`) runs
  the corpus on every commit. If you can, also update the case counts in
  [docs/testing.md](../docs/testing.md#bypass-corpus) and the test count in
  the README (`pytest --collect-only -q` prints it); otherwise the maintainer
  will.
- Or, without writing code: open a **Bypass corpus case** issue with the
  payload and the output of step 4.

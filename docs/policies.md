# Writing policies

`config/policies.yaml` decides every call. It is deterministic (no LLM),
default-deny, and hot-reloaded: save the file and the next call uses it (an
invalid file is rejected and the previous policy stays in force; check with
`mcp-gateway --check`).

## How a decision is made

1. **Find the rule** for `<server>.<tool>`: an exact `tool:` match, else the
   server's wildcard `<server>.*`. No rule: **deny** (`rule: default`).
2. A rule with `decision: deny` denies.
3. Every constraint on the rule must pass, in this order: `arguments`, `sql`,
   `paths`. The first failure **denies** and is reported.
4. `rate_limit` is checked last (denied calls do not use up the budget).
5. Otherwise the rule's `decision` applies: `allow`, or `require_approval`
   (a person must approve each call, see [configuration.md](configuration.md#approval)).

Each decision records the rule (`tool:` pattern) and the check that decided
it (`decision`, `arguments.<name>`, `sql`, `paths[i]`, `rate_limit`); both
appear in the error the agent sees and in the audit log.

Tools that are denied outright (no rule, or a `deny` rule) are also hidden from
`search_tools`, so the agent never sees their descriptions.

Before the policy runs, the gateway validates the arguments against the tool's
own input schema and fills in schema defaults, so **the policy checks exactly
what is sent**.

## Rule reference

```yaml
version: 1
default: deny            # the only accepted value

rules:
  - tool: server.tool    # or server.*
    decision: allow      # allow | deny | require_approval
    reason: Shown in denials and approval prompts.
    arguments:           # optional, per argument name
      name:
        required: true
        max_length: 80           # strings: characters; other values: JSON length
        pattern: "[a-z]+"        # regex, must match the WHOLE value (strings only)
        allowed_values: [a, b]   # exact match; true is not 1
        minimum: 1               # numbers only; booleans are not numbers
        maximum: 100
    sql:                 # optional: this tool takes SQL
      argument: sql
      allowed_statements: [select]   # select, insert, update, delete
      dialect: sqlite                # sqlite, postgres, mysql, duckdb, tsql, bigquery, snowflake
      max_length: 10000
      allow_comments: false
      deny_functions: []             # extra, on top of the built-in dangerous ones
    paths:               # optional: arguments that are filesystem paths
      - argument: path
        allowed_dirs: [../data]      # relative to policies.yaml's folder
        relative_to: ../data         # base for relative values (default: first allowed dir)
    rate_limit:          # optional
      max_calls: 30
      per_seconds: 60
      scope: tool        # tool (all callers) or session (per client)
```

A `deny` rule cannot have constraints (they would never run). One rule per
`tool:` value; one sql/path rule per argument.

## What the SQL rule rejects

Always, whatever `allowed_statements` says:

- input that does not tokenize or parse, or that sqlglot only understands as an
  opaque command (`VACUUM`, `REPLACE INTO`, `EXPLAIN`, ...);
- more than one statement (`SELECT 1; DROP TABLE t`); a trailing `;` is fine;
- comments (`--`, `/* */`, `#`) unless `allow_comments: true`;
- `DROP`, `CREATE`, `ALTER`, `PRAGMA`, `ATTACH`/`DETACH`, `SET`, `GRANT`,
  `REVOKE`, transactions, `COPY`, `MERGE`, `TRUNCATE`, `SELECT ... INTO`,
  `FOR UPDATE` locks;
- statements of a disallowed kind **anywhere in the tree**, e.g.
  `WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x` under
  `allowed_statements: [select]`;
- dangerous functions: `load_extension`, `readfile`, `writefile`,
  `pg_read_file`, `pg_sleep`, `lo_import`, `dblink`, `load_file`, `sleep`,
  `benchmark`, `xp_cmdshell`, `openrowset` and more, plus `deny_functions`;
- NUL, control and invisible characters.

**Also use a read-only database role.** The rule parses with sqlglot, not your
database's parser.

## What the path rule rejects

- non-strings, empty values, values over 4096 characters;
- NUL, control and invisible/bidi characters;
- percent-encoding (`%2e%2e%2f`, also double-encoded);
- any `..` segment, with `/` or `\`, also after Unicode NFKC normalisation
  (fullwidth `．．／`);
- Windows device names (`NUL`, `CON.txt`, ...), alternate data streams
  (`file:stream`), UNC and device paths (`\\server\share`, `\\?\C:\`);
- anything whose real path (symlinks followed) is not inside an allowed dir.

## Recipes

Read-only database tool:

```yaml
- tool: db.query
  decision: allow
  sql: {argument: sql, allowed_statements: [select], dialect: postgres}
  arguments:
    limit: {minimum: 1, maximum: 1000}
  rate_limit: {max_calls: 60, per_seconds: 60, scope: session}
```

Writes need a person:

```yaml
- tool: db.query_write
  decision: require_approval
  reason: Changes production data.
  sql: {argument: sql, allowed_statements: [insert, update]}
```

A server you trust for reads, with one dangerous tool removed:

```yaml
- tool: github.*
  decision: allow
- tool: github.delete_repository
  decision: deny
  reason: Irreversible.
```

Only some values allowed:

```yaml
- tool: deploy.trigger
  decision: require_approval
  arguments:
    environment: {required: true, allowed_values: [staging]}
    ref: {required: true, pattern: "v[0-9]+\\.[0-9]+\\.[0-9]+"}
```

Messages out of the system (exfiltration channels) should never be plain
`allow`:

```yaml
- tool: mail.send_email
  decision: require_approval
  arguments:
    to: {required: true, pattern: "[^@]+@example\\.com"}
```

## Testing a policy

```bash
mcp-gateway --check            # schema and cross-references
make test                      # includes the bypass corpus in tests/test_policy.py
```

Add your own bypass attempts to `tests/test_policy.py`; every case there must
stay denied.

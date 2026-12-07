# Writing policies

`config/policies.yaml` decides every call. It is deterministic (no LLM),
default-deny, and hot-reloaded: save the file and it is in force within two
checks (about 4 seconds by default; the gateway waits until the file has
stopped changing, so a half-written save is never loaded). An invalid file is
rejected and the previous policy stays in force; check with `mcp-gateway-guard --check`.

## How a decision is made

1. **Find the rule** for `<server>.<tool>`: the exact `tool:` rules, else the
   server's wildcard `<server>.*` rules. No rule: **deny** (`rule: default`).
   Among the rules of that pattern, the first whose `principals:` matches the
   caller applies, in file order; if none does, **deny** (`rule: default`, check
   `principals`). A narrower pattern never falls through to a broader one
   ([below](#rules-for-some-callers-principals)).
2. A rule with `decision: deny` denies.
3. Every constraint on the rule must pass, in this order: `arguments`, `sql`,
   `paths`. The first failure **denies** and is reported.
4. **Labels**: if the session holds a label the rule lists in `blocked_after`,
   **deny**, naming the earlier read ([below](#information-flow-labels)).
5. `rate_limit` is checked last (denied calls do not use up the budget).
6. Otherwise the rule's `decision` applies: `allow`, or `require_approval`
   (a person must approve each call, see [configuration.md](configuration.md#approval)).
   A label the rule lists in `approval_after` turns `allow` into
   `require_approval`.

Each decision records the rule (`tool:` pattern) and the check that decided
it (`decision`, `arguments.<name>`, `sql`, `paths[i]`, `labels.<label>`,
`rate_limit`); both
appear in the error the agent sees and in the audit log.

Tools that no call could get through are also hidden from `search_tools`, so the
agent never sees their descriptions: no rule, a `deny` rule, or a rule that needs
an argument the tool's input schema cannot carry (an `arguments` entry with
`required: true`, an `sql` or `paths` argument the schema does not have and
does not allow as an extra property).

Before the policy runs, the gateway validates the arguments against the tool's
own input schema and fills in schema defaults, so **the policy checks exactly
what is sent**.

## Rule reference

```yaml
version: 1
default: deny            # the only accepted value

servers:                 # optional: facts every rule for one server shares
  db:
    sql_dialect: postgres  # every sql rule of db.* parses as this dialect
  files:
    resources: allow       # its resources (default: deny); see "Resources and prompts"
    prompts:               # its prompts (default: deny)
      decision: allow
      names: [summarize]   # only these

rules:
  - tool: server.tool    # or server.*
    principals:          # optional: only these callers (HTTP with serve.auth.oidc)
      users: [alice@example.com]
      groups: [data-team]
    decision: allow      # allow | deny | require_approval
    reason: Shown in denials and approval prompts.
    arguments:           # optional, per argument name
      name:
        required: true
        max_length: 80           # strings: characters; other values: JSON length
        pattern: "[a-z]+"        # regex, must match the WHOLE value (strings only); a
                                 # match that takes over 0.25 s is a denial
        allowed_values: [a, b]   # exact match; true is not 1
        minimum: 1               # numbers only; booleans are not numbers
        maximum: 100
    sql:                 # optional: this tool takes SQL
      argument: sql
      allowed_statements: [select]   # select, insert, update, delete
      dialect: sqlite                # sqlite, postgres, mysql, duckdb, tsql, bigquery, snowflake
      mode: allowlist                # denylist (default) or allowlist, see below
      max_length: 10000
      allow_comments: false
      deny_functions: []             # extra, on top of the built-in dangerous ones
      allow_functions: []            # allowlist mode: extra functions to allow
    paths:               # optional: arguments that are filesystem paths
      - argument: path
        allowed_dirs: [../data]      # relative to policies.yaml's folder
        relative_to: ../data         # base for relative values (default: first allowed dir)
        denied_names: [.env, "*.pem", .git]   # names off-limits anywhere inside them
    rate_limit:          # optional
      max_calls: 30
      per_seconds: 60
      scope: tool        # tool (all callers) or session (per client)
    result:              # optional: this tool's results (unset fields: gateway.yaml `results:`)
      max_bytes: 65536   # cut results above this (default: limits.max_result_bytes)
      redact: [secrets, pii]         # [] for none
      injection: strip   # flag | strip | block
```

A `deny` rule cannot have constraints (they would never run). One sql/path
rule per argument. Several rules may share a `tool:` value only when they differ
in `principals:`; the one without `principals:` (if any) comes last.

**SQL dialect.** Each server's SQL is parsed in one dialect. Pin it under
`servers:` (`servers: {db: {sql_dialect: postgres}}`), or state it on one of the
server's `sql` rules and the server's other SQL rules share it. A policy whose
SQL rules have **no** dialect, or two different ones for one server, does not
load: guessing a dialect is how a parser reads a query differently from the
database.

## Rules for some callers (`principals`)

With [`serve.auth.oidc`](configuration.md#serveauthoidc-one-principal-per-user)
each HTTP request is made by a named user with groups, from their identity
provider's token. A rule with `principals:` applies only to them:

```yaml
rules:
  - tool: db.query
    principals: {groups: [data-team]}
    decision: allow
    sql: {argument: sql, allowed_statements: [select], dialect: postgres}
  - tool: db.query
    principals: {users: [bob@example.com]}
    decision: require_approval
  - tool: db.*
    decision: allow      # every other db tool, for everyone
```

- A rule matches a caller whose id is in `users` or who is in any of `groups`.
  Names are exact and case-sensitive; patterns (`*`, `?`, `[`) are refused, so a
  group name never matches more than it says.
- Rules sharing a `tool:` value are tried in file order. A rule without
  `principals:` matches everyone, so it must come last; two rules with the same
  `principals:` do not load.
- **No fall-through.** Above, `carol@example.com` (group `sales`) calling
  `db.query` is denied: rules for `db.query` exist and none is hers, and the
  `db.*` rule is not consulted. Otherwise a rule meant to give one group a tool
  would hand it to everyone else through the wildcard.
- Over stdio the caller is `stdio`, with a static `auth_token` it is `token`;
  neither has groups. A `principals:` rule applies to them only if it names that
  id in `users`.
- `search_tools` hides from each caller the tools no rule could allow them.
- Each rule has its own `rate_limit` budget: the data team's calls never use up
  the catch-all rule's.
- Labels belong to the caller: with OIDC each user carries their own
  ([below](#information-flow-labels)).

```text
$ mcp-gateway-guard policy explain db.query sql="SELECT 1" --user carol@example.com --group sales
caller     carol@example.com (groups: sales)
tool       db.query
arguments  {"sql": "SELECT 1"}
rule       2 rule(s) for 'db.query', but none applies to carol@example.com (groups: sales) (rules never fall through to a broader pattern), so the default applies
checks
  (none: no rule matched)
verdict    DENY
decided by rule 'default', check principals
reason     no policy rule for 'db.query' applies to carol@example.com (groups: sales) (default deny)
```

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
- dangerous functions: `load_extension`, `readfile`, `writefile`, `fsdir`,
  `pg_read_file`, `pg_sleep` (and `_for`/`_until`), `lo_import` and the other
  large-object functions, `dblink*`, `query_to_xml` and its family, `nextval`,
  advisory locks, `pg_reload_conf`, `load_file`, `sleep`, `benchmark`, `get_lock`,
  `xp_cmdshell`, `openrowset`, `openquery` and more (the full list is
  `policy/sql_catalog.py`), plus `deny_functions`. In denylist mode a function
  nobody listed still passes: that is what `mode: allowlist` is for;
- NUL, control and invisible characters;
- Unicode-escaped identifiers and strings (`U&"..."`): PostgreSQL decodes them,
  so the function it runs is not the name that was checked;
- in T-SQL, an unquoted identifier spelled like a statement keyword:
  `SELECT 1 DELETE FROM t` is two statements to SQL Server (no separator
  needed) but one `SELECT` with an alias to the parser. Quote real names:
  `[delete]`;
- in DuckDB, a table name that is a file or URL (`FROM 'data.csv'`,
  `FROM "s3://..."`), and the functions that read files, the environment or
  run SQL given as text (`read_csv`, `read_text`, `glob`, `getenv`, `query`, ...).

**`mode: allowlist`** goes further: the query must be one `SELECT` (or a
`UNION` of them, or a subquery), and every node of its tree must be a construct
known to be safe (tables, columns, joins, filters, grouping, ordering, window
functions, `CASE`, casts, literals) and every function a known-safe one
(arithmetic, string, date, aggregate and JSON-reading functions). Anything else
is denied, including functions the catalog has never heard of; add the ones you
need with `allow_functions: [similarity, ...]` (the dangerous ones above can
never be allowed). The denylist still runs in allowlist mode as a backstop. The
shipped policies and the `sqlite` and `postgres` templates use allowlist mode;
`denylist` stays the default so existing policies keep working.

**Also use a read-only database role.** The rule parses with sqlglot, not your
database's parser.

## What the path rule rejects

- non-strings, empty values, values over 4096 characters;
- NUL, control and invisible/bidi characters;
- percent-encoding (`%2e%2e%2f`, `%u002e`, also double-encoded);
- any `..` segment, with `/` or `\`, also after Unicode NFKC normalisation
  (fullwidth `．．／`);
- Windows device names (`NUL`, `CON.txt`, `CONIN$`, ...), alternate data streams
  (`file:stream`), UNC and device paths (`\\server\share`, `\\?\C:\`);
- a leading `~` (`~/.ssh/id_rsa`, `~root`, also `./~/...`): the check would read it as a
  folder named `~`, but many servers (server-filesystem among them) expand it
  to a home folder;
- a segment ending in a dot or a space (`secret.txt.`, `dir /x`): Windows
  strips those, so the name checked would not be the name opened;
- Unicode whitespace other than the plain space (U+1680, U+2028, ...): a
  server that trims its input would open a different path;
- variable and command syntax (`$HOME`, `${X}`, `$(cmd)`, backticks,
  `%USERPROFILE%`): a server or its shell may expand it after the check;
- drive-relative paths (`C:name`): Windows resolves them against that
  drive's current folder, not the allowed one;
- anything whose real path (symlinks and junctions followed) is not inside an
  allowed dir. "Inside" is decided by **file identity**: the target, or one of
  its existing parent folders, must be the very same folder as an allowed one.
  So `C:\Program Files`, `c:\program files` and the 8.3 name `C:\PROGRA~1` are
  one folder, and two
  folders that differ only in case inside a case-sensitive NTFS folder are two.
  An allowed folder that does not exist yet is compared by name.

The check runs before the server opens the file: a link created in between is
not caught (see [limitations.md](limitations.md)).

**Secrets inside an allowed folder.** A project folder usually holds files an
agent has no business reading: `.env`, private keys, `.git` (its config can
hold tokens). `denied_names` lists file and folder names, with `*` and `?`
wildcards, that are off-limits at any depth below the allowed folder, for reads
and for writes:

```yaml
    paths:
      - argument: path
        allowed_dirs: [/home/me/project]
        denied_names: [.env, ".env.*", "*.pem", "*.key", "id_rsa*", .git, .ssh, .aws]
```

`/home/me/project/.env`, `/home/me/project/app/.git/config` and
`/home/me/project/certs/server.pem` are refused ("'.env' is off-limits (denied
name '.env')"); `/home/me/project/.envrc` is not. Names are matched on the real
path (symlinks followed) relative to the allowed folder, so a link named
`notes.txt` that points at `.env` is refused too; letter case is ignored on
Windows and macOS. Each name is one component: `secrets/*.json` is rejected
when the policy loads. The `filesystem` template (below) sets this list.

## Recipes

Read-only database tool:

```yaml
servers:
  db: {sql_dialect: postgres}
rules:
  - tool: db.query
    decision: allow
    sql: {argument: sql, mode: allowlist}
    arguments:
      limit: {minimum: 1, maximum: 1000}
    rate_limit: {max_calls: 60, per_seconds: 60, scope: session}
```

Writes need a person (same `db` server, so the pinned dialect applies):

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

Results that should never reach the model unmasked:

```yaml
- tool: crm.lookup_customer
  decision: allow
  result: {redact: [pii], injection: block, max_bytes: 32768}
```

## Information-flow labels

An allowed tool that sends data out (chat, email, HTTP) is how a secret leaves
once an injected agent has read it. Labels stop the second half: a call that
reads a **source** puts a label on the session, and a rule can refuse its tool
to any session holding that label.

```yaml
servers:
  db: {sql_dialect: postgres}
labels:
  secret:
    description: credentials and keys
    sources:
      - tool: files.read_file
        paths: {argument: path, names: [".env", ".env.*", "*.pem", "secrets"]}
      - tool: db.query
        sql: {tables: [users, payments]}
      - resource: vault                       # any resources/read of server `vault`
  customer:
    sources:
      - tool: crm.*                           # every successful crm call
    expires_after_seconds: 3600               # optional; default: until the gateway stops
rules:
  - {tool: files.read_file, decision: allow, paths: [{argument: path, allowed_dirs: [~/project]}]}
  - {tool: slack.post_message, decision: allow, blocked_after: [secret, customer]}
  - {tool: web.fetch, decision: allow, approval_after: [secret]}
```

After `files.read_file` reads `.env`, `slack.post_message` is denied with:

```
Denied by the gateway policy (rule 'slack.post_message', check labels.secret):
this session read '.env' with files.read_file at 10:42:07 UTC (label 'secret'),
so slack.post_message is blocked for the rest of this session. slack.post_message
was not run. Do not retry the same call; tell the user it was blocked.
```

and `web.fetch` needs approval, with the read shown in the prompt.

| Source field | Labels the call when |
| --- | --- |
| `paths: {argument, names, relative_to?}` | any file or folder name on the way to the file matches one of `names` (`fnmatch`, ignoring case), read as written, in NFKC form, without trailing dots or spaces or a `:stream` suffix, and as the real path after symlinks and junctions. `argument` may hold one path or a list. `relative_to` defaults to the base folder of the rule's path check on the same argument |
| `sql: {tables, argument?, dialect?}` | the statement touches any listed table (joins, subqueries and CTEs included; views are not expanded). The dialect comes from `servers:` |
| `resource: <server>` (`uris: [regex]` optional) | a `resources/read` of that server (of a matching URI) |
| `tool` only | every call to the tool |

**When the matcher cannot decide, the label is added**: an argument that is not
a string or list of strings, a missing argument, a path with a hidden or
control character or one the OS cannot resolve, SQL that does not parse.

**When a label is added:** after the call ran and any of its text reached the
agent (a result, a tool error, a withheld result, a server's error message), and
before that text is returned. A denied, timed-out or unreachable call adds
nothing. In `dry-run` a would-be call adds its labels as if it ran.

**Scope.** Over stdio, one gateway process is one session. Over HTTP, labels
belong to the principal (today: everyone with the bearer token), not to the
`mcp-session-id`, so reconnecting does not shed them. Labels survive a policy
reload; they are lost when the gateway restarts.

**Load checks.** A rule naming an undefined label, and a label no rule names,
are load errors: both would block nothing. A reload that removes a label some
session still holds is logged (`labels_orphaned` in the `policy.reload`
audit entry).

**Audit.** A source call's entry has `labels_added`; a denial has `label` and
`label_source` (the read behind it); an approval has `labels_held`.

`policy test` cases can set `after:` (calls made earlier in the session) or
`labels:` (labels held) and check `adds:`; `policy explain --label secret`
shows the verdict for a session holding the label. What labels do not cover:
[limitations.md](limitations.md). Design: [design/taint.md](design/taint.md).

## Results

After a tool runs, its result is cleaned (terminal escapes, hidden characters),
then **redacted**, **cut to size**, and **checked for instructions** aimed at
the AI, in that order. Gateway-wide defaults are in `gateway.yaml`
(`results:`, see [configuration.md](configuration.md#results)); a rule's
`result:` overrides them for its tool, field by field.

| Field | Values | Effect |
| --- | --- | --- |
| `redact` | `secrets`, `pii` | `secrets`: token-shaped strings (`sk-...`, `ghp_...`, AWS keys, JWTs, private keys), the value in `password=...`, `DB_PASSWORD: '...'`, `"api_key": "..."` and the like (the name is kept) and the secret values in gateway.yaml become `[REDACTED:secret]`. `pii`: emails, card numbers that pass the Luhn check, US SSNs (`123-45-6789`) and phone numbers become `[REDACTED:email]` and so on. The audit entry counts what was hidden |
| `max_bytes` | 1024 or more | results above it are cut (text kept up to about half the limit, other blocks replaced by a note) |
| `injection` | `flag` (default), `strip`, `block` | `flag`: a warning is put in front. `strip`: the lines that look like instructions are removed, then the result is checked again and blocked if anything is still found. `block`: the agent gets an error saying the tool **ran** but its result was withheld, so it does not run it again |

All of this is pattern matching: it reduces exposure, it is not a guarantee.

## Resources and prompts

Downstream resources and prompts go through the gateway too, under the same
default deny. Nothing of a server's is listed or readable until `servers:` says so:

```yaml
servers:
  docs:
    resources: allow                       # every resource of `docs`
  files:
    resources:
      decision: allow
      uris: ['file:///home/me/notes/.*\.md']   # only these (full match, the server's own URI)
      result: {redact: [secrets], injection: strip}
  team:
    prompts: {decision: allow, names: [standup, summarize]}
```

The agent sees a resource as `mcp-gateway-guard://<server>/<its own URI>`
(`mcp-gateway-guard://docs/docs://guide/install`) and a prompt as `<server>.<prompt>`
(`team.standup`). Templates are listed the same way. What comes back is
cleaned, size-limited, redacted and scanned for injected instructions exactly
like a tool result, and every read or prompt is a `resource` or `prompt` audit
entry. There is no `require_approval` for these: reading one is allowed or not.
Change notifications and subscriptions are not forwarded; clients list again.

## Templates

Built-in rules for well-known servers, written for their real tool names. Each
ends with a `<server>.*` rule, so a tool the server adds later gets a decision
someone chose rather than the bare default.

| Template | For | What it does |
| --- | --- | --- |
| `filesystem` (`fs`) | `@modelcontextprotocol/server-filesystem` | reads inside the project run; writes, edits and moves inside it need approval; nothing outside it |
| `github` | `github-mcp-server`, `@modelcontextprotocol/server-github` | reads run (rate-limited); every write (comments, PRs, merges, pushes) needs approval |
| `postgres` (`pg`) | `@modelcontextprotocol/server-postgres`, `postgres-mcp` | one `SELECT` per call; everything else denied |
| `sqlite` | `mcp-server-sqlite`, `examples/sqlite_server.py` | one `SELECT` per call, schema listing; writes denied |
| `slack` | `@modelcontextprotocol/server-slack` | reads run (rate-limited); posting, replying and reacting need approval |
| `fetch` (`web`) | `mcp-server-fetch` | public `https://` host names only (no `http`, localhost, IP addresses or user info), rate-limited |
| `memory` | [`@modelcontextprotocol/server-memory` 2.2.3](https://github.com/modelcontextprotocol/servers/blob/e849e7cd19678b358ec1cd0465a74e122b6443c1/src/memory/index.ts) | reading the graph runs; creating, adding and deleting need approval (a page can plant false "memories" later sessions trust) |
| `brave-search` (`brave`) | [`@brave/brave-search-mcp-server` 2.2.0](https://github.com/brave/brave-search-mcp-server/tree/4ec7ebb19cb86044357d0a4b1ccccdbd81cf5246/src/tools) | the seven searches run (rate-limited); `brave_answers` and `brave_summarizer`, which bill a paid AI plan, need approval |
| `playwright` (`browser`) | [`@playwright/mcp` 0.0.86](https://github.com/microsoft/playwright-mcp/blob/1c3292069e5e04b6f206734eaa64464c6fc10cea/README.md) | snapshots, screenshots (plain file names only) and other looks run; navigation and new tabs only to public `https://` host names; clicks, typing, forms and request details need approval; `browser_evaluate`, `browser_run_code_unsafe`, file uploads and cookie or storage reads are denied |
| `notion` | [Notion's hosted MCP server](https://developers.notion.com/guides/mcp/mcp-supported-tools) (`mcp.notion.com`, docs of 2026-11-11), through a stdio proxy such as `mcp-remote` | reads run (rate-limited); creating, editing, moving, deleting (to the Trash), commenting, calendar changes and agent sessions need approval |
| `stripe` | [Stripe's hosted MCP server](https://docs.stripe.com/mcp) (`mcp.stripe.com`, docs read 2026-12-07), with an agent API key in `headers` | reads run (rate-limited); `stripe_api_write` (refunds, payouts, deletes), Atlas, recipients and feedback need approval; `send_money`, `transfer_money` and `convert_currency` are denied |
| `gitlab` | [GitLab's MCP server](https://docs.gitlab.com/user/model_context_protocol/mcp_server_tools/) (`/api/v4/mcp`, GitLab 19.7 docs), with a personal access token in `headers` or through an OAuth proxy | reads run (rate-limited); every write (comments, merge requests, merges, commits, pipelines, manual jobs, Duo sessions, vulnerabilities) needs approval; `delete_pipeline` is denied. The docs list tools per toolset without a description each, so reads and writes were sorted by the toolset text and GitLab's `get_`/`list_` naming |
| `google-drive` (`gdrive`, `drive`) | [Google's Drive MCP server](https://developers.google.com/workspace/drive/api/reference/mcp) (`drivemcp.googleapis.com`, docs of 2026-12-04), through a proxy that does Google OAuth | reading and search run (rate-limited); creating, changing, copying, commenting, access requests and trashing need approval; `share_file` is denied |
| `aws` | [the AWS MCP Server](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html) (managed by AWS, through `mcp-proxy-for-aws`; docs read 2026-12-07) | documentation, skills, regions and task status run; `aws___run_script`, `aws___call_aws` and `aws___get_presigned_url` need approval. The superseded local `awslabs.aws-api-mcp-server` is not covered: its tools are denied |
| `atlassian` (`jira`, `confluence`) | [`mcp-atlassian` v0.24.8](https://github.com/sooperset/mcp-atlassian/tree/29518e3a438c1f92ad71bd78e7f02bdd0d3ee06c/src/mcp_atlassian/servers), the best-known Jira and Confluence server | the 58 tools tagged read run (rate-limited); the 37 tagged write (create, edit, transition, comment, link, upload, restrictions) need approval; deleting issues, pages and attachments is denied |

The newer templates link the source their tool names were read from, with the
version or date, in the policy's opening comment. There is no Linear template:
Linear's MCP docs (https://linear.app/docs/mcp) publish no tool list.

Use them when setting up, or print one to paste into an existing policy:

```bash
mcp-gateway-guard init --template filesystem --template sqlite=notes   # NAME[=SERVER]
mcp-gateway-guard policy templates                                     # list them
mcp-gateway-guard policy templates github --server gh                  # print as policies.yaml
mcp-gateway-guard policy templates github --server gh --tests          # its sample calls
```

Without `=SERVER`, `init` applies a template to every imported server that runs
its package. `filesystem` is scoped to `--project` (default: the current
folder). The `fetch` pattern checks the URL, not where its name resolves: a
public name that points at a private address still passes, so run the server
where it cannot reach your network if that matters.

## Modes: rolling a policy out

`policy.mode` in `gateway.yaml` (or `MCP_GATEWAY__POLICY__MODE`):

| Mode | The call | The audit log |
| --- | --- | --- |
| `enforce` (default) | allowed, denied or sent for approval by the policy | the verdict |
| `audit-only` | **forwarded, whatever the policy says**; no approval is asked | the verdict it would have had, with `mode` and `enforced: false` |
| `dry-run` | never forwarded; the agent gets an error saying what the policy would have done | the verdict, `status: dry_run` |

The other checks stay on in every mode: unknown tools, schema validation, size
limits, changed tool definitions, and "no audit line, no call". In `audit-only`
`search_tools` shows every tool, including the ones the policy would deny, so
their use shows up in the log. `dry-run` is a rehearsal of `enforce`, so it
hides the same tools `enforce` hides.

The mode lives in `gateway.yaml` and not in `policies.yaml` on purpose: the
policy hot-reloads, so if the mode lived there, one edit could switch
enforcement off without a restart. The gateway logs a warning at startup when
it is not enforcing.

A typical rollout: run in `audit-only` for a few days, draft a policy with
`policy suggest`, review it, check it with `policy test`, then switch to
`enforce`.

## Testing a policy

```bash
mcp-gateway-guard --check                                   # schema and cross-references
mcp-gateway-guard policy test checks/*.yaml                 # sample calls and expected verdicts
mcp-gateway-guard policy explain files.read_file path=../x  # which rule and check decide one call
mcp-gateway-guard policy suggest -o draft.yaml              # a draft allowlist from the audit log
```

Each command uses the policy the gateway would load, or `--policies FILE` (read
on its own, without `gateway.yaml`, which is handy in CI).

### `policy test`

```yaml
version: 1
policy: ../config/policies.yaml   # optional, relative to this file
tests:
  - name: reads inside the project
    tool: files.read_file
    arguments: {path: notes.txt}
    expect: allow                 # allow | deny | require_approval
  - name: no climbing out
    tool: files.read_file
    arguments: {path: ../secrets.txt}
    expect: deny
    rule: files.read_file         # optional: the rule that must decide it
    check: paths[0]               # optional: the check that must decide it
  - name: the rate limit holds
    tool: sqlite.run_query
    arguments: {sql: SELECT 1}
    repeat: 31                    # make the call 31 times; check the last verdict
    expect: deny
    check: rate_limit
  - name: only the data team queries
    tool: db.query
    arguments: {sql: SELECT 1}
    principal: {user: carol@example.com, groups: [sales]}   # default: stdio
    expect: deny
    check: principals
```

Every case starts with a fresh rate limiter, so cases never affect each other.
The exit status is 0 when every case passes, 1 when any fails and 2 when a test
file or its policy cannot be read (`-v` lists the passing cases too), so it fits
in CI or a pre-commit hook. Several files run in one go
(`policy test checks/*.yaml`); every file runs even after one fails, and the
worst result sets the exit status. `examples/policy-tests/` holds the test files
of the example policies.

`--format github` prints the same report plus one
[workflow command](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands)
per failing case, which GitHub Actions shows as an annotation on the line where
the case starts:

```text
::error file=checks/policy-tests.yaml,line=46,title=policy test failed%3A deleting a note is denied::expected deny, got allow (rule 'sqlite.delete_note', check decision: ...)
```

A test file or policy that cannot be read is annotated too (on the line of the
YAML error or of the case it names, when there is one). The readable report is
printed between `stop-commands` markers with a random token, so a case name or
reason holding `::` and a newline is never read as a command; in the
annotations those characters are escaped.

### Policy tests in CI (GitHub Actions)

`actions/policy-test` is a composite action that installs the gateway and runs
`policy test --format github` on your files, so a pull request that changes a
verdict fails with an annotation naming the case:

```yaml
# .github/workflows/policy.yml in your repository
name: Policy
on:
  pull_request:
    paths: [policies.yaml, policy-tests/**]
permissions:
  contents: read
jobs:
  policy-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: vinayak533/mcp-gateway/actions/policy-test@<full commit SHA>
        with:
          files: |
            policy-tests/*.yaml
```

| Input | Default | What it does |
| --- | --- | --- |
| `files` | (required) | test files, one path or glob pattern per line (`**` matches folders); a pattern that matches no file fails the step |
| `policies` | | test every file against this policy instead of the one each file names with `policy:` |
| `python-version` | `3.12` | the Python the gateway is installed with (3.11 or later) |
| `report` | | also write the output, annotations included, to this file (to upload, or to check in a later step) |

- **Pin it to a full commit SHA**, as you would any third-party action. The
  gateway that runs is the one at that commit, installed with the exact,
  hashed dependency versions of that commit's `uv.lock` (runtime dependencies
  only), so the action and the gateway can never disagree. It needs no secrets
  and only `contents: read`.
- It installs into a virtual environment under `RUNNER_TEMP` with a Python from
  `actions/setup-python` (`update-environment: false`): your job's Python and
  `PATH` are left as they were.
- Inputs reach the action's steps only as environment variables, and the files
  reach the gateway as separate arguments (the steps are Python, in
  `actions/policy-test/policy_test.py`): a file name or pattern such as
  `$(touch x).yaml` is a file name, nothing more.
- Paths in annotations are relative to the working folder, which is the
  repository root unless you change it; run the action from there so GitHub
  can place them on the pull request's files.
- A test file's `policy:` is relative to the test file. A glob that also matches
  the policy itself (`checks/*.yaml` with the policy in `checks/`) fails: a
  policy is not a test file. Keep test files in a folder of their own.

This repository runs the action on its example policies on Linux, macOS and
Windows, and checks that a copy of the policy with one verdict broken fails
with the annotation for that case (`.github/workflows/policy-test-action.yml`).

### `policy explain`

```text
$ mcp-gateway-guard policy explain sqlite.run_query '{"sql": "DELETE FROM notes"}'
policy     config/policies.yaml
tool       sqlite.run_query
arguments  {"sql": "DELETE FROM notes"}
rule       exact rule 'sqlite.run_query'
           its reason: Read-only queries only.
checks
  ok    arguments.max_rows: 'max_rows' not given (optional)
  FAIL  sql: DELETE statements are not allowed (allowed: select)
  --    rate_limit: not checked (an earlier check decided)
verdict    DENY
decided by rule 'sqlite.run_query', check sql
reason     DELETE statements are not allowed (allowed: select)
```

Arguments are one JSON object or `key=value` pairs (`limit=5` is a number,
`path=a b.txt` a string). `--user ID` and `--group NAME` (repeatable) explain the
call as that OIDC caller; without them the caller is `stdio`. The explanation
comes from the same code that decides real calls, so it cannot disagree with
the gateway.

### `policy suggest`

Reads the `call` entries of the audit log (rotated files included) and writes a
draft with one rule per tool that was called:

- a tool with nothing risky about it gets `allow`, plus a `paths` rule for
  each argument that only ever held paths inside `--project`, and an `sql`
  rule for each argument that only ever held one `SELECT`;
- a **risky** tool gets `require_approval` and a `# REVIEW` comment saying
  why: it runs shell commands, it wrote SQL (or its name says it does), it
  touched paths outside the project, or its name says it deletes, sends or
  publishes something. It is never set to `allow`: that is your call;
- a tool the gateway **refused every time** (denied, or blocked because its
  definition changed) is also flagged `# REVIEW never ran`: those entries are
  attempts, not behaviour, and an attempt may be a prompt injection trying a
  tool nobody allowed;
- what the current policy chose on purpose is kept: a tool whose latest call
  hit an explicit `deny` rule stays `deny`, and one under a `require_approval`
  rule (other than the default) stays at least `require_approval`.

Values the log redacted or cut short are ignored rather than guessed at. If an
argument was missing from some calls, the tool gets `require_approval` and a
note, because a `paths` or `sql` rule would deny those calls and leaving it off
would allow any value. The draft is a starting point: it allows what agents
did, not what they should be allowed to do. Read it, then `policy test` it.

Options: `--audit-log`, `--project`, `--min-calls N`, `-o FILE` (`--force` to
overwrite). Tools of servers that are no longer in `gateway.yaml` are left out.

Add your own bypass attempts to `tests/test_policy.py`; every case there must
stay denied.

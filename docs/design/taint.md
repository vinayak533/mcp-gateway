# Design: information-flow labels (taint tracking)

Status: **implemented** (roadmap task 2.1). The owner's answers to the open
questions are recorded at the end of [Open questions](#open-questions-for-the-owner);
[Implementation notes](#implementation-notes) lists where the code differs from
the text below.

## The problem

Today a policy judges each call on its own. An injected agent can read a secret
with one allowed tool (`files.read_text_file path=.env`) and send it out with
another allowed tool (`slack.post_message`). Both calls pass. This is the
"allowed tools can still leak data" bullet in [limitations.md](../limitations.md).

This design adds **labels**: facts about what a session has already seen. A read
that matches a declared *source* puts a label on the session; rules can then
block or escalate tools for a session that holds that label:

> Denied by the gateway policy (rule 'slack.post_message', check labels.secret):
> this session read '.env' with files.read_text_file at 10:42:07 UTC (label
> 'secret'), so slack.post_message is blocked for the rest of this session.

It keeps the security principles: the decision stays deterministic and inside
`PolicyEngine.evaluate()` (so `policy explain` shows it), no language model is
involved, anything the gateway cannot decide adds the label rather than leaving
it off, and nothing is forwarded after an unexpected error.

## Policy shape

Refined from the roadmap's sketch (the differences are explained below).

```yaml
# policies.yaml
labels:
  secret:
    description: Credentials and keys.            # optional, shown in explain
    sources:
      - tool: files.read_text_file
        paths: {argument: path, names: [".env", ".env.*", "*.pem", "secrets"]}
      - tool: files.read_multiple_files
        paths: {argument: paths, names: [".env", ".env.*", "*.pem", "secrets"]}
      - tool: db.run_query
        sql: {tables: [users, payments]}
      - resource: vault                            # any resource of server 'vault'
  customer-data:
    expires_after_seconds: 3600                    # optional; default: never
    sources:
      - tool: crm.*                                # every call to the crm server

rules:
  - tool: slack.post_message
    decision: allow
    blocked_after: [secret, customer-data]         # deny once the session holds either
  - tool: fetch.fetch
    decision: require_approval
    approval_after: [secret]                       # already approval; the prompt says why
  - tool: mail.send
    decision: allow
    approval_after: [secret]                       # allow, but ask once 'secret' is held
```

### Sources

A source says which successful calls put a label on the session.

| field | meaning |
| --- | --- |
| `tool` | An exact `<server>.<tool>` or a `<server>.*` wildcard. Matches like a rule's `tool`, but every source that matches applies (there is no "most specific wins"). |
| `paths` | `{argument, names, relative_to?}`. The call carries the label if **any name** on the way to the file matches one of `names` (`fnmatch` patterns, ignoring case). `argument` may hold one path or a list of paths. |
| `sql` | `{argument?, tables}`. The call carries the label if the statement reads any table named in `tables` (ignoring case and schema). `argument` defaults to the tool rule's `sql.argument`, else `sql`. |
| `resource` | A server name. A `resources/read` of that server carries the label; with `uris: [regex, ...]`, only resources whose own URI matches one in full. |
| none of the above | Every successful call to `tool` carries the label. |

A source may set `paths` or `sql`, not both, and `resource` cannot be combined
with `tool`.

**Name patterns, not `**` globs.** The roadmap sketch used
`match: ["**/.env*"]`. `**` means different things in `fnmatch` (where `*`
already crosses `/`), `PurePath.match` (right-anchored) and
`PurePath.full_match` (Python 3.13+ only; the gateway supports 3.11). A
matcher that reads a pattern differently from its author is how a bypass gets
in. `names` uses the matching the gateway already has and tests for
`denied_names` in path rules: each file or folder name on the way to the file is
compared with each pattern, ignoring case. `"**/secrets/**"` becomes
`names: [secrets]`, and `"**/.env*"` becomes `names: [".env*"]`.

**What a path is matched as.** Every reading the path check already considers:
the value as written, its NFKC form (fullwidth `．ｅｎｖ` is `.env`), and the
real path after following symlinks and junctions (a `notes.txt` that links to
`.env` matches). On Windows the real path is the long name, so `ENV~1` cannot
hide `.env`. Relative paths resolve against `relative_to`, else against the
base folder of the tool rule's path check on the same argument. A source whose
paths cannot be resolved that way is a **load error**, not a guess at the
gateway's working folder.

**When matching cannot decide, the label is added.** An argument that is not a
string or a list of strings, a path the gateway cannot resolve, SQL it cannot
parse, a resource URI it cannot read: the call (if the policy lets it run at
all) carries the label. The cost is an extra label; the alternative is a
secret read with none.

**SQL tables.** sqlglot (already used by the SQL check) lists every table the
statement touches, including joins, subqueries and CTEs. A CTE named `users`
counts as `users`. Views are not expanded: list a view that exposes a labelled
table as a table of its own.

### Rules

| field | meaning |
| --- | --- |
| `blocked_after: [label, ...]` | The call is **denied** (`check: labels.<name>`) while the session holds any of them. |
| `approval_after: [label, ...]` | An `allow` becomes `require_approval` while the session holds any of them. On a `require_approval` rule it changes nothing but is allowed: it states intent, and survives a later change of the rule to `allow`. |

Validation, at load and at every hot reload (a policy that fails keeps the
previous one in force, as today):

- a label named in `blocked_after` or `approval_after` must be defined under
  `labels:` (a typo such as `secrte` would otherwise block nothing);
- a label cannot be in both lists of one rule;
- a `deny` rule cannot have either list (it would never be checked);
- **every label with sources must be named by at least one rule**: a label that
  blocks nothing is a mistake, not a policy;
- label names follow server-name syntax (`[a-z][a-z0-9_-]{0,31}`).

Labels belong to rules, not to servers: an exact rule overrides its server's
wildcard (as today), and does not inherit the wildcard's `blocked_after`.
`policy explain` says which rule matched, so this is visible.

### What was dropped from the sketch, and why

- **`labels: [external]` on a rule, and the empty `external: {}` label.** In the
  sketch it classifies the tool as a sink, but nothing reads that
  classification: `blocked_after` already says what the rule does. Keeping one
  place where labels come from (`sources`) and one place where they act
  (`blocked_after` / `approval_after`) makes a policy readable top to bottom.
- **`paths.match` with `**` globs**: replaced by `names` (see above).

## What a session is

Labels are kept per **label scope**:

| transport | scope | why |
| --- | --- | --- |
| stdio | the gateway process | One stdio process serves exactly one client. The scope ends when the client disconnects and the process exits. |
| Streamable HTTP, `serve.auth.oidc` | the user (`user:<id>`, the token's `user_claim`) | Each person carries their own labels, across all their sessions and clients (task 2.3). |
| Streamable HTTP, `serve.auth_token` | the token (`http`): every holder is one principal, so one scope for the whole gateway | |

Not the `mcp-session-id`, in either HTTP mode. On legacy (2025) connections the
client can drop its session and open a new one at any time (`initialize`
without the header), which would shed every label; on protocol 2026-07-28 there
is no session id at all (the SDK routes those requests statelessly).

Rate limits with `scope: session` keep using the session key (with OIDC,
`user:<id>|http:<session>`); labels and rate limits answer different questions.

Two stdio clients (Claude Code and Claude Desktop) run two gateway processes, so
they never share labels. Two HTTP clients of the same OIDC user share that
user's scope; two clients with the same static token share one scope. That
over-blocks, which is the safe direction.

## When a label is added

**A label marks data the agent may have received.** So a source call's labels
are added at the moment downstream output for it is about to reach the agent,
and only then:

| outcome of a source call | label? | why |
| --- | --- | --- |
| denied, approval rejected / timed out / unavailable, dry-run | no | never forwarded |
| `forward` audit entry could not be written | no | denied before forwarding |
| server unavailable, tool not found | no | the gateway knows it did not run |
| timeout, unexpected error while waiting | no | the agent receives only the gateway's own message, no downstream text |
| result (`ok`), including one later redacted, flagged or stripped | **yes** | the agent receives it |
| result withheld (`result_blocked`) | **yes** | the agent receives no data, but the call ran; kept simple and strict |
| tool error (`isError: true`) | **yes** | the error text comes from the server and can quote the file ("invalid JSON near `API_KEY=sk-...`") |
| downstream JSON-RPC error | **yes** | its message (cleaned, 500 characters) is shown to the agent |

This refines the roadmap's "after a source call succeeds and is forwarded":
*succeeds* here means "the server answered", because a tool error is an answer
that reaches the agent.

**Ordering.** The label is in the store before the result is returned to the
MCP layer, so any call the agent makes after seeing the data is evaluated with
the label. A call made *concurrently* with the source call was composed before
the data reached the agent, so it cannot carry it.

**Progress messages.** The gateway relays the downstream server's progress
notifications while a call runs, and their `message` text could carry data
before the result (and the label) arrive. For a call that matches a source, the
progress numbers are still relayed but the message text is withheld.

**Computed before forwarding.** Which labels a call would add is a pure function
of the policy, the tool and the arguments. It is computed before the call is
forwarded; if that computation raises, the call is denied as an internal error
and nothing is forwarded. After the call, adding to the store is a set
insertion.

**Resources.** A `resources/read` through the gateway that matches a `resource`
source adds its label on the same terms (the contents reach the agent).

## Checks in `evaluate()`

The order becomes: rule match, `deny` rule, `arguments`, `sql`, `paths`,
**`labels`**, `rate_limit`, decision.

- After `paths`: a call with a bad path is reported for its path, which the agent
  can fix; a label cannot be fixed by retrying.
- Before `rate_limit`: a call blocked by a label does not use up the budget,
  like every other denial.
- `blocked_after` is checked before `approval_after`: if both apply, the call is
  denied.
- The check name is `labels.<label>`, the first held label in the rule's list
  order. The decision's reason names the earlier read (wording below).

The engine stays immutable. The label store is passed in, like the rate limiter:
`PolicyEngine(config, limiter, labels)`. `evaluate()` takes the scope as a
keyword argument. A store that raises is an internal error, which is a deny.

The re-evaluation after an approval (`_still_approvable`) and the second round
of a multi-round approval both run the label check. If, while the person was
deciding, the session gained a label that the rule names, the approval is
**stale** and the call is not run: the person approved a call in a state they
were not shown.

`search_tools` is unchanged in this version: a tool blocked for this session
still shows in search, with its rule's `policy`. The call explains the block.

## Do labels expire?

**No, by default.** A secret that reached the model stays in its context for the
rest of the conversation, and the gateway cannot see when that ends. So a label
lasts as long as its scope: the stdio process, or the HTTP gateway's run.

A label may set `expires_after_seconds` for data whose sensitivity fades, or for
HTTP deployments where one long-lived scope would otherwise block a shared token
for days. Reading another source of the same label renews it. Expiry uses the
monotonic clock; the times in messages are wall-clock UTC.

There is no command to clear labels from a running gateway in this version: a
channel that can clear labels is a channel an injected agent could try to reach.
Restarting the gateway clears them.

## Wording

Every message names the label, what was read, with which tool, and when (UTC,
the same clock as the audit log), so the user can find the read in the audit log.

| source kind | read as |
| --- | --- |
| path | `read '.env' with files.read_text_file` (the argument as the agent sent it, cleaned, cut to 120 characters; for a list, the first match and `and 2 more`) |
| SQL | `queried table 'users' with db.run_query` |
| resource | `read resource 'vault://prod/key'` |
| bare tool | `called crm.get_contact` |
| undecidable | `called files.read_text_file with a path the gateway could not check (labelled to be safe)` |

If the session holds the label from several reads, the **first** is named,
with `and N later reads`.

**Denial** (the `reason`, inside the existing denial text):

> Denied by the gateway policy (rule 'slack.post_message', check labels.secret):
> this session read '.env' with files.read_text_file at 10:42:07 UTC (label
> 'secret'), so slack.post_message is blocked for the rest of this session.
> slack.post_message was not run. Do not retry the same call; tell the user it
> was blocked.

With `expires_after_seconds`, "for the rest of this session" becomes
"until 11:42:07 UTC".

**Approval** (escalated by `approval_after`):

> Policy rule: mail.send (needs approval: this session read '.env' with
> files.read_text_file at 10:42:07 UTC, label 'secret')

**Every approval prompt** also lists the labels the session holds, whether or not
the rule names them, because the person deciding should know what the agent has
seen:

> Session history: read '.env' with files.read_text_file at 10:42:07 UTC (label
> 'secret'). Check that the arguments do not carry that data out.

## `policy explain` and `policy test`

`policy explain` runs on a throwaway engine, so it has no live session. It gets a
repeatable `--label NAME` that says which labels the session is assumed to hold:

```text
$ mcp-gateway-guard policy explain slack.post_message text=hi --label secret
...
checks
  ok    arguments.text: ...
  FAIL  labels.secret: the session holds 'secret' (assumed with --label), so
        slack.post_message is blocked
verdict     DENY
```

When the explained call is itself a source, explain adds a line:

```text
labels      if this call runs, the session gets: secret (path name '.env' matches '.env')
```

`policy test` cases get three optional fields:

```yaml
tests:
  - name: no posting after reading .env
    after:                                   # calls made first, in the same session
      - {tool: files.read_text_file, arguments: {path: .env}}
    tool: slack.post_message
    arguments: {text: hi}
    expect: deny
    check: labels.secret
  - name: same, by stating the label
    labels: [secret]                         # held before the call
    tool: slack.post_message
    arguments: {text: hi}
    expect: deny
  - name: reading a pem file labels the session
    tool: files.read_text_file
    arguments: {path: keys/server.pem}
    expect: allow
    adds: [secret]                           # the labels this call would add
```

Each `after` call is evaluated on the case's engine. One the policy lets run
(allow, or require_approval assumed approved) is treated as forwarded and
answered, and adds its labels. One the policy denies fails the case, naming
it: a setup step that does not happen is a broken test, not a pass.

## Hot reload

The label store lives in `PolicyStore` next to the rate limiter and is handed to
every new engine, so a reload never clears labels.

A label records **what happened**; a reload changes **what labels mean**:

- a rule that gains `blocked_after: [secret]` blocks sessions that already hold
  `secret`, immediately;
- a source removed from `secret` does not take `secret` away from sessions that
  already read it;
- a label removed from the policy stays in the store, unused. If a later policy
  defines it again, it applies again. The `policy.reload` audit entry lists
  `labels_orphaned` (held labels the new policy does not define), and the
  gateway log warns, because renaming a label silently lifts it.

## Audit entries

| entry | new fields |
| --- | --- |
| `call` of a source call that ran | `labels_added: ["secret"]`: every label this call put on the session (also when it already held it, so every read is on record) |
| `call` denied or escalated by a label | `check: "labels.secret"` (existing field), `label: "secret"`, `label_source: {correlation_id, tool, detail, at}` of the read named in the message |
| `call` with `approval_after` on a rule that already needs approval | `labels_held` (what the prompt showed) |
| `policy.reload` | `labels_orphaned: [...]` when non-empty |

`label_source.correlation_id` points at the `call` entry of the read, so the
whole flow can be followed in the log. Argument values in `detail` pass through
the audit redactor like any argument.

## Policy modes

- `enforce`: as above.
- `audit-only`: calls are forwarded, so sources add labels as usual; a call that
  a label would block is logged with its `labels.<name>` verdict and
  `enforced: false`.
- `dry-run`: nothing is forwarded. A call the policy would let run adds its
  labels as if it had run (marked `dry_run` in the audit entry), so the verdicts
  reported for later calls are the ones enforce mode would give.

## Failure modes

| what fails | what happens |
| --- | --- |
| Computing a call's source labels raises | The call is denied (`internal_error`) before it is forwarded. |
| A source cannot decide (odd argument type, unresolvable path, unparseable SQL) | The label is added (if the call runs). |
| The store lookup in `evaluate()` raises | Deny (`internal-error` rule), as for any exception in evaluation. |
| The store is full | Held labels are **never evicted** (eviction would lift a block). A source call from a scope the store does not know yet is denied before forwarding. With OIDC a scope is a user, so the limit (10,000 scopes) is 10,000 distinct users who read a labelled source in one gateway run; the 10,001st is denied that read until the gateway restarts or labels expire. |
| The source call fails without reaching the server | No label (table above). |
| The source call fails after the server answered | Label (table above). |
| The `forward` audit entry cannot be written | Denied, not forwarded, no label (unchanged). |
| A label is gained while a person is deciding an approval the rule names it in | The approval is stale; the call is not run. |
| Policy reload fails | The previous policy stays, with the same store. |
| The gateway restarts | All labels are gone (see the remaining gap). |

## The remaining gap

What [limitations.md](../limitations.md) will say after this change, in place of
"Allowed tools can still leak data":

- **Only declared sources label a session.** A secret read through a tool, path,
  table or view that is not a source carries no label. Copying the secret
  somewhere undeclared (writing `.env` into `notes.txt`) and reading it in a
  *new* session launders it; in the same session the label is already held.
- **Only marked tools are blocked.** A tool that sends data out and has no
  `blocked_after` / `approval_after` still sends it. Strict mode (open question
  1) would close this.
- **Labels live as long as the gateway process.** A client that restarts the
  gateway and resumes the conversation (the secret still in the model's
  context) starts with no labels.
- **Labels say that the session saw a secret, not where it went.** Every marked
  tool is blocked, even for data unrelated to the secret, and an unmarked tool
  can carry an encoded copy. The gateway does not inspect outbound arguments for
  the secret's value (an encoding defeats that, so it is not a decision signal).
- **With a static `auth_token`, everyone who holds it is one scope.** With
  `serve.auth.oidc` each user is a scope; a user's labels follow them across
  sessions, but a person with two accounts has two scopes.
- **What the agent can do outside the gateway is unchanged**: its own shell,
  web fetch or other MCP servers.
- **`search_tools` does not reflect labels**: a blocked tool still shows in
  search, and the call is denied.

## Test plan

**Models and loading** (`tests/test_labels.py`): undefined label in a rule; a
label in both lists; lists on a deny rule; a label with sources that no rule
names; bad label names; `paths` without a resolvable base; `resource` with
`tool`; templates and example policies still load.

**Source matching**: path names as written, NFKC (fullwidth), different case,
symlink and junction to `.env`, 8.3 short name (Windows), a list argument, a
non-string argument (label), unresolvable path (label), `.env.local` with
`.env.*`, a folder name (`secrets/a.txt`); SQL tables in joins, subqueries,
CTEs, quoted and schema-qualified, unparseable (label); resource URIs.

**Store**: scopes never share labels; expiry and renewal; full store refuses a
new scope's source call and never evicts; thread safety under concurrent adds.

**Engine**: `blocked_after` denies with `check: labels.<name>`; `approval_after`
escalates; order (a path failure is reported first; a label denial does not use
rate-limit budget); `explain` steps and `not_reached`; a raising store denies.

**Gateway** (with the test servers): a label is added only when the server
answered (every row of the table above, one test each); label computation that
raises denies before forwarding; progress text withheld for source calls;
approval stale when a named label arrives during the wait; approval prompts list
held labels; audit fields; `audit-only` and `dry-run` behaviour.

**Property tests** (Hypothesis, `tests/test_properties_policy.py`): random
interleavings of source calls, sink calls and unrelated calls across several
scopes, with random outcomes (answered, tool error, timeout, unavailable), run
through the gateway with a spy on the downstream manager. Invariant: **no call
to a tool whose rule blocks label L is ever forwarded in a scope after a
forwarded, answered call in that scope matched a source of L.** Second
invariant: a scope never holds a label without a matching answered call in
that scope (no cross-scope leaks, no labels from denied calls).

**Bypass corpus** (new `bypass-corpus/taint.yaml`, sequence cases with
`steps`): a label set by one tool and exfiltration attempted by three others
(two denied, one escalated); every source-spelling evasion above as a separate
case; reload mid-session (labels survive, a newly added `blocked_after` applies
at once, a removed source does not unlabel); two sessions do not share labels;
and allow cases (a clean session may post; a non-matching read adds nothing).

**End to end** (`tests/test_e2e.py`, real gateway process over stdio): read
`.env` with the example file server, then post with a test "slack" server:
denied, and the message names the read, the tool and the time.

**`policy test` / `explain`**: the `after`, `labels` and `adds` fields; a
denied `after` step fails the case; `--label`.

The new code lives under `src/mcp_gateway/policy/`, so the weekly mutation job
(which mutates `policy/*`) covers it.

## Files

| file | change |
| --- | --- |
| `src/mcp_gateway/policy/labels.py` (new) | the store, source matching, message text |
| `src/mcp_gateway/policy/models.py` | `labels:`, `blocked_after`, `approval_after`, validation |
| `src/mcp_gateway/policy/engine.py` | the `labels` check |
| `src/mcp_gateway/policy/store.py` | owns the label store; `labels_orphaned` |
| `src/mcp_gateway/policy/testing.py`, `__main__.py` | `after`, `labels`, `adds`, `--label` |
| `src/mcp_gateway/server.py` | label scope, labels added after the answer, progress text, audit, stale approvals |
| `src/mcp_gateway/approval.py` | session history in prompts |
| `src/mcp_gateway/passthrough.py` | resource sources |
| `docs/policies.md`, `docs/limitations.md`, `docs/threat-model.md`, `CHANGELOG.md` | documentation |

## Alternatives considered

- **Labels inside `PolicyEngine`.** Rejected: the engine is immutable and is
  replaced on every reload, which would clear labels.
- **Labelling on the attempt** (before forwarding). Rejected: a denied or failed
  read would label the session though no data moved, and it contradicts "only
  after forwarding".
- **Matching outbound arguments against the secret's value.** Rejected as a
  decision signal: base64, hex, splitting or paraphrase defeat it. It could be
  added later as a warning only.
- **A model judging whether a call exfiltrates.** Rejected: no language model in
  any allow/deny decision.
- **Per-`mcp-session-id` scopes over HTTP.** Rejected for now: a client can shed
  labels by opening a new session, and 2026-07-28 connections have no session id.

## Open questions for the owner

My recommendation is first in each.

1. **Strict mode.** With the proposed shape, a sink nobody marked still leaks.
   (a) Ship per-rule `blocked_after` / `approval_after` as above, with the
   "every label must be used" load check, and document the gap; or (b) also add
   a label option `then: deny_unmarked`, under which a session holding the label
   may only call tools whose rule lists it in a new `allowed_after`. (b) is
   default deny for flows but makes every policy with labels longer. I recommend
   (a) now and (b) as a follow-up if users ask.
2. **HTTP scope.** (a) the principal (one scope per static token, per user with
   OIDC since 2.3), as above; or (b) the `mcp-session-id`, which blocks less but
   can be shed by reconnecting.
3. **Tool errors add labels.** (a) yes (any downstream text that reaches the
   agent); or (b) only `ok` results, as the roadmap's "succeeds" reads literally.
4. **Dropping `labels: [external]` on rules** and the empty `external: {}` label
   from the sketch: (a) drop; (b) keep as documentation only.
5. **`names` instead of `**` globs** for path sources: (a) `names`; (b) `**`
   globs with a matcher of our own.
6. **Expiry**: (a) none by default, optional `expires_after_seconds`, no runtime
   clear command; (b) a default expiry.
7. **Resource reads as sources in this task**: (a) yes; (b) later, and say so in
   limitations.md.

**Decisions (owner, step 2):** 1 (a), with every label required to be named by
some rule and every named label required to be defined. Strict mode is **not**
built; it can be added later as an opt-in flag (a label option such as
`then: deny_unmarked`, with `allowed_after` on rules) without changing policies
that do not use it. 2 (a). 3 (a). 4 (a). 5 (a), on the condition that a pattern
can match a folder on the way to the file (`names: [secrets]` covers
`secrets/token.txt`): it can, see the notes below. 6 (a). 7 (a).

## Implementation notes

- **Names are matched against every folder of the real path, from the root.**
  Besides each written segment (as written, NFKC, with trailing dots and spaces
  and a `:stream` suffix removed), every component of `os.path.realpath` is
  compared, not just the components below `relative_to`. A pattern such as
  `secrets` therefore also matches when the base folder itself sits under a
  folder of that name. That can only add labels.
- **Undecidable inputs, as implemented:** a value that is not a string or a list
  of strings, an empty list, a list over 1,000 items, a missing argument, a path
  over 4,096 characters, a path containing a control or format character (a
  server that drops a zero-width space would open `.env`), a path the OS cannot
  resolve, SQL over 100,000 characters or that does not parse, a resource URI
  whose `uris` pattern check times out. Each adds the label (bypass-corpus/taint.yaml has a case
  for each kind).
- **Full store:** at 10,000 scopes, a source call from a scope that holds no
  labels yet is denied before it is forwarded; existing labels are never
  dropped.

## Risks

- **Over-blocking leads to labels being switched off.** One shared HTTP scope,
  and labels that last the whole run, can block legitimate work. Mitigations:
  clear messages naming the read, `expires_after_seconds`, `explain` / `test`
  support, and per-user scopes with `serve.auth.oidc` (2.3).
- **A false sense of safety.** Authors will forget a sink or a source. The load
  check catches unused labels, the docs list the gap, and question 1 offers the
  strict alternative.
- **More moving parts in the call pipeline** (progress text, approval staleness,
  audit fields). The property tests run the real pipeline with random outcomes,
  and the corpus pins each case.
- **Cost.** One extra `realpath` per source call and a second sqlglot parse for
  SQL sources; both are small next to a downstream call.

# Limitations

An honest list of what the gateway does **not** protect against or does not
do yet. The reasoning behind each is in [threat-model.md](threat-model.md).

## Security

- **It is one layer, not the only one.** Give downstream servers the least
  privilege they need: a read-only database role, a sandboxed file root, scoped
  API tokens. The gateway's checks are a second line, not a replacement.
- **It only sees what is routed through it.** An agent that also has MCP
  servers configured next to the gateway, or its own built-in tools (a shell,
  file editing, web fetch: Claude Code's `Bash`, `Edit` and `WebFetch`, for
  example), can do through them what the policy forbids, and none of it is
  checked or audited. `init` offers to make the gateway the client's only MCP
  server, and `mcp-gateway-guard doctor` reports the bypasses it can see (other MCP
  entries, no client using the gateway, client shell tools, shell-like
  downstream servers); turning off the client's own tools is the client's
  setting, not the gateway's.
- **SQL is checked with sqlglot, not your database's parser.** Differences
  between the two could let a crafted statement through. Unparseable, opaque,
  commented and multi-statement SQL is denied to narrow that gap.
- **Path checks happen before the server opens the file.** A symlink or
  junction created between the check and the open (TOCTOU), by the server, by a
  concurrent call or by any other process that can write inside an allowed
  folder, is not caught by the gateway. Containment is decided by file identity,
  so case variants and 8.3 short names are handled; names ending in a dot or a
  space are refused.
- **Prompt injection is mitigated, not solved.** The gateway limits what an
  injected agent can do and flags suspicious text, but cannot stop an LLM from
  being persuaded. Detection is a pattern heuristic and misses novel phrasing.
  It reads through hidden characters, terminal escapes, full-width letters,
  look-alike letters from other alphabets (the skeletons of Unicode's
  confusables list) and runs of base64 or hex, two layers deep. It does not
  read other languages, other encodings (URL encoding, rot13, compression), a
  third layer of encoding, past the first 16 KiB of an encoded run, or more
  than 64 KiB of decoded text in one scan. `results.injection: strip` /
  `block` remove or withhold what it finds, nothing more.
- **Result redaction is pattern matching and off by default.** `results.redact`
  masks known secret shapes, the gateway's configured secrets and common PII
  formats (email, Luhn-valid card numbers, US SSNs, phone numbers); anything in
  another format gets through.
- **Results keep zero-width characters.** Emoji sequences and several scripts
  need them, so only terminal escapes, control characters, bidi overrides and
  Unicode tag characters are removed from results. Tool definitions lose every
  invisible character.
- **Some tools are refused outright.** A tool with an unsafe name, a schema over
  64 KiB or nested deeper than 12 levels, or hidden characters in a property
  name is not offered (the gateway log and a `tool.rejected` audit entry say
  why). A `default` or `enum` value with hidden characters is shown to the
  model cleaned but never rewritten: the server's own value is what is checked
  and sent.
- **Some schemas cannot be checked, and their calls are denied.** A `$ref` to
  another document, a check that takes over a second, or `patternProperties`
  together with `unevaluatedProperties`. The denial says which.
- **Information-flow labels cover what the policy declares, nothing more.**
  A session that read a labelled source (`.env`, a `users` table, a resource) is
  blocked from the tools marked `blocked_after` / `approval_after` for that label
  ([policies.md](policies.md#information-flow-labels)). What remains:
  - *Only declared sources label a session.* A secret read through a tool, path,
    table or view that is not a source carries no label. Copying it somewhere
    undeclared (writing `.env` into `notes.txt`) and reading that in a *new*
    session launders it; in the same session the label is already held.
  - *Only marked tools are blocked.* An outbound tool with no `blocked_after` /
    `approval_after` still sends; mark every tool that can send data out.
  - *Labels are lost when the gateway restarts.* They live in the gateway's
    memory. A client that restarts the gateway and resumes the conversation, with
    the secret still in the model's context, starts with a clean slate.
  - *A label says the session saw a secret, not where it went.* Every marked tool
    is blocked, even for data unrelated to the secret, and outbound arguments are
    not searched for the secret's value (an encoding defeats that).
  - *With a static `auth_token`, everyone who holds it is one label scope*, so
    one client's read blocks the others. With `serve.auth.oidc` each user is a
    scope, and at most 10,000 users can read labelled sources in one gateway run
    (the next one is denied that read; labels are never dropped to make room).
  - *`search_tools` does not reflect labels*: a blocked tool is still listed, and
    the call is denied.
  - A tool with no labelled reads, or a sink nobody marked, can still be used by
    an injected agent: use `require_approval` for outbound tools.
- **Elicitation approvals depend on the client.** A client that auto-accepts
  elicitations approves everything. `terminal` and `web` approvals do not
  depend on the agent's client.
- **The audit log is local; its hash chain shows edits, not every tampering.**
  `mcp-gateway-guard audit verify` finds an entry changed, removed or inserted, and the
  oldest entries removed (other than by rotation). It finds
  the newest entries cut off, or the whole log rewritten, only against a signed
  checkpoint (`audit checkpoint`, then `verify --checkpoints DIR`) or a hash you
  noted earlier (`verify --expect HASH`); entries after the last checkpoint can
  still be cut off unseen, and someone who deletes the log *and* every
  checkpoint leaves only "no checkpoints" behind. Keep the signing key away from
  the gateway's account and copy checkpoints off the machine.
- **Identity only over HTTP, and only as good as the identity provider.** With
  `serve.auth.oidc` each user is a principal that rules (`principals:`), rate
  limits, labels, approvals and the audit log see; with a static `auth_token`
  every holder is one principal, `token`; over stdio the caller is `stdio`.
  What remains:
  - *Revocation waits for `exp`.* There is no token introspection: a user removed
    at the provider keeps access until their token expires (use short-lived
    tokens), and a key removed from the JWKS keeps working until the next fetch
    (`jwks_cache_seconds`).
  - *Groups are what the token says.* The gateway does not look them up anywhere
    else; whoever controls the provider's group claims controls the rules.
  - *JWT only*: no opaque tokens, mTLS or SAML; asymmetric signatures only.
  - *Resources and prompts are per server, not per user*: everyone who passes
    authentication gets the same `servers:` rules.
- **Tool-definition pinning lasts for one gateway run.** A server that serves a
  poisoned definition from the very first connection is pinned in that state;
  pinning catches *changes*, not a bad first impression. Review new servers.
- **A change a server does not announce is seen late.** A server that changes a
  tool without `tools/list_changed` (or, on protocol 2026-07-28, without
  offering `subscriptions/listen`, so it cannot announce it) is caught at the
  next health probe, up to `health_check_seconds` (10 s) later. Calls in that
  window are still validated against the pinned schema and the model still
  sees the pinned description, but they reach the changed server. Approved
  calls are re-checked with a fresh `tools/list` before they run. Lower
  `health_check_seconds` for servers you trust less.

## Search

- Measured on our own evaluation set of 45 queries over 35 tools
  ([search-eval.md](search-eval.md)): bge-base reaches 95.6% top-3 and 82.2%
  top-1; with the default threshold the right tool is visible for at least 90%
  of queries. Your tool catalog will differ; rerun `make eval-search` with your
  own queries.
- **Accuracy falls as the catalog grows.** With synthetic look-alike tools added,
  bge-base's top-3 goes from 95.6% (35 tools) to 93.3% (50), 82.2% (200) and
  75.6% (1000); top-1 from 82.2% to 73.3%. Keyword search and a keyword +
  semantic hybrid did no better at any size, so the gateway does not use them
  while the model is available. Other tool documents, BM25 blended in at
  several weights, two-stage search (servers first) and a cross-encoder
  reranker did not reach 90% top-3 at 1,000 tools either; the reranker was
  worse and over ten times slower ([search-at-scale.md](search-at-scale.md)).
  With hundreds of tools, give them descriptive names and descriptions, or
  split them across gateways.
- Search is English-oriented (bge-base-en-v1.5).
- The first start loads the model (about 1 s, about 530 MiB of memory for
  bge-base on CPU). bge-small needs about 210 MiB but scored below the 90% top-3
  target with the BGE query instruction.

## Protocol and platform

- Downstream transports: stdio and Streamable HTTP (no legacy SSE).
- Agent-facing transports: stdio and Streamable HTTP.
- The HTTP endpoint closes a connection whose request (headers and body) has not
  arrived whole within `serve.read_timeout_seconds` (10 s), so slow-loris clients
  are cut off; it does not limit how many connections a client opens in that
  time, or how fast. A flood of new connections is still bounded only by the
  operating system. Keep the endpoint on loopback (the default), or behind a
  reverse proxy that limits connections per client.
- Downstream resources and prompts are proxied (allowed per server, see
  [policies.md](policies.md#resources-and-prompts)), but without approvals,
  change notifications or subscriptions; sampling and roots are not proxied.
- Elicitation approvals need a client that supports elicitation; otherwise the
  next configured method is used, and with none available the call is denied.
- The terminal approver needs a controlling terminal, which GUI-launched
  clients (Claude Desktop) do not provide; use `web` there.
- Symlink-escape tests are skipped on Windows without Developer Mode (they run
  in CI on Linux and macOS); junction tests run on Windows without it. The 8.3
  short-name test is skipped on volumes where short names are disabled.
- The Helm chart runs one replica (`Recreate`): approvals, rate limits and the
  audit log live in one process, so there is no high availability; a restart
  drops pending approvals. Its kind install test runs in CI only.
- Team mode (`approval.web.team`) keeps pending approvals in the gateway's
  memory (a restart denies them) and reads the audit log from the local file
  (the newest 1 MiB of the current file, not rotated ones). It does no TLS
  itself, and there is no login flow: admins paste a bearer token, which the
  page keeps in the tab's `sessionStorage`, where script in the page's origin
  could read it (the page's CSP allows only its own script).
- The agent framework examples (`examples/agents/`) are run by hand, not in
  CI, and only their `--fake` paths have been run; a real model needs
  `OPENAI_API_KEY`. The Python clients (OpenAI Agents SDK, LlamaIndex, CrewAI)
  do not answer MCP elicitation, so their approvals go to the web page.
  LlamaIndex's `BasicMCPClient` opens a session per call, so over stdio it
  starts a new gateway (and approval page URL) for every call.
- `search_tools` in `audit-only` mode lists every tool, including ones the
  policy would deny, so that their use is logged; `dry-run` and `enforce` hide
  them.

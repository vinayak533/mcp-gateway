# Limitations

An honest list of what the gateway does **not** protect against or does not
do yet. The reasoning behind each is in [threat-model.md](threat-model.md).

## Security

- **It is one layer, not the only one.** Give downstream servers the least
  privilege they need: a read-only database role, a sandboxed file root, scoped
  API tokens. The gateway's checks are a second line, not a replacement.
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
  It reads through hidden characters, terminal escapes and full-width letters,
  but not through look-alike letters from other alphabets, other languages, or
  encodings such as base64. `results.injection: strip` / `block` remove or
  withhold what it finds, nothing more.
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
- **Allowed tools can still leak data.** If a rule allows a tool that sends data
  out (HTTP, email, chat), an injected agent can use it. Use `require_approval`.
- **Elicitation approvals depend on the client.** A client that auto-accepts
  elicitations approves everything. `terminal` and `web` approvals do not
  depend on the agent's client.
- **The audit log is local; its hash chain shows edits, not every tampering.**
  `veto-mcp audit verify` finds an entry changed, removed or inserted, but not
  the newest entries being cut off or the whole log rewritten. Keep the last
  hash elsewhere or ship the log off the machine if that matters.
- **No multi-user model.** One stdio process serves one client; over HTTP every
  holder of the bearer token is the same principal.
- **Tool-definition pinning lasts for one gateway run.** A server that serves a
  poisoned definition from the very first connection is pinned in that state;
  pinning catches *changes*, not a bad first impression. Review new servers.

## Search

- Measured on our own evaluation set of 45 queries over 35 tools
  ([search-eval.md](search-eval.md)): bge-base reaches 95.6% top-3 and 82.2%
  top-1; with the default threshold the right tool is visible for at least 90%
  of queries. Your tool catalog will differ; rerun `make eval-search` with your
  own queries.
- Search is English-oriented (bge-base-en-v1.5).
- The first start loads the model (about 1 s, about 530 MiB of memory for
  bge-base on CPU). bge-small needs about 210 MiB but scored below the 90% top-3
  target with the BGE query instruction.

## Protocol and platform

- Downstream transports: stdio and Streamable HTTP (no legacy SSE).
- Agent-facing transports: stdio and Streamable HTTP.
- Only `tools` are proxied. Downstream resources and prompts are not exposed.
- Elicitation approvals need a client that supports elicitation; otherwise the
  next configured method is used, and with none available the call is denied.
- The terminal approver needs a controlling terminal, which GUI-launched
  clients (Claude Desktop) do not provide; use `web` there.
- Symlink-escape tests are skipped on Windows without Developer Mode (they run
  in CI on Linux and macOS); junction tests run on Windows without it. The 8.3
  short-name test is skipped on volumes where short names are disabled.
- `search_tools` in `audit-only` mode lists every tool, including ones the
  policy would deny, so that their use is logged; `dry-run` and `enforce` hide
  them.

## Not done yet

- A real-agent trial (Phase 12: 20 requests through Claude Code or Claude
  Desktop) has to be run by a person; the requests and a scoring script are in
  `evals/` and the procedure in [agents.md](agents.md).
- The Docker image has not been built in this repository's own environment
  (no Docker available where it was written); CI does not build it either.
- Not published to PyPI.

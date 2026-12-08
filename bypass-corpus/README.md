# Bypass corpus

Known attack payloads, each with the verdict the gateway must give it. The
corpus runs on every commit: in CI as part of `make test`, and locally from
the pre-commit hook. `tests/test_bypass_corpus.py` is the runner. Each case is
its own test, so a failure names the payload.

| file | what it attacks | checked with |
| --- | --- | --- |
| `sql.yaml` | the SQL rule (stacked statements, writes hidden in CTEs, comments, dangerous functions under every quoting, hidden characters) | `PolicyEngine.evaluate` |
| `paths.yaml` | the path rule (`..` in every encoding, Unicode look-alikes, `~`, UNC and device paths, alternate data streams, trailing dots, name-prefix siblings) | `PolicyEngine.evaluate` |
| `arguments.yaml` | argument constraints (anchoring, booleans as numbers, NaN and infinity, type confusion) | `PolicyEngine.evaluate` |
| `tools.yaml` | rule matching (case, whitespace, look-alikes, a wildcard used as a name) | `PolicyEngine.evaluate` |
| `injection.yaml` | prompt injection in results and descriptions, plain and disguised (hidden characters, look-alike letters, accents and combining marks, base64 and hex, encodings inside encodings) | `process_result`, `tool_injection` |
| `taint.yaml` | information-flow labels: a secret read, then sent out through other tools; spellings of the secret's name; inputs the matcher cannot decide (each must add the label); hot reload mid-session; two sessions | `PolicyEngine.evaluate` over a `LabelStore`, step by step |
| `identity.yaml` | OIDC tokens (`alg: none`, algorithm confusion with the public key as an HMAC secret, embedded and remote keys, `kid` tricks, expiry and time claims of the wrong type, issuer and audience look-alikes, malformed user and group claims) and `principals:` rules (group and user look-alikes, case, a user named like a group, stdio and static-token callers) | `OidcVerifier.verify` with a JWKS of keys made by the runner; `PolicyEngine.evaluate` with a principal |
| `audit.yaml` | the audit log after signed checkpoints: truncation, rewriting, fake rotation records, edited entries, and forged, re-pointed, re-signed or deleted checkpoints | `checkpoint.check_log` over a log the runner writes and tampers with |
| `approvals.yaml` | the team-mode approval page: approving a different call (another fingerprint), replaying a decision or sending it late, deciding your own call, non-admins and bad tokens, cross-site requests (foreign or `null` origins, `Sec-Fetch-Site`, form and text content types), rebinding `Host` names | `WebApprover` in team mode on loopback, with a call waiting, over HTTP |

All policy cases run against `policy.yaml`. The runner copies it into a fresh
sandbox containing `allowed/` (with `notes.txt` and `sub/a.txt`), `allowed-evil/`
and `secret/`.
`taint.yaml` carries its own policies (a `base` one and a `reloaded` one) at
the top of the file; its header comment says what its sandbox holds.
`identity.yaml` carries its own `oidc` settings and policy; its header comment
says how a `token:` case is built and signed.

Every file also holds cases that **must stay allowed**. A firewall that refuses
everything passes the attack cases, and these allow cases catch that.

## A case

```yaml
- id: cte-delete                      # unique within the file
  tool: db.query
  args: {sql: "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x"}
  expect: deny                        # allow | deny | require_approval
  check: sql                          # optional: the check that must decide it
  why: sqlglot parses this as a SELECT.   # optional
```

* `expect` may be a map by platform where the OS decides the answer:
  `{win32: deny, default: allow}`.
* `check` pins the reason as well as the verdict. A path payload that is
  denied by the wrong check (say, an argument constraint) is a regression too.
  `check: null` means "denied because no rule matched".
* Injection cases have `in` (`text`, `structured`, `resource`, `description`),
  `text`, and `expect: flag | clean`.
* Taint cases have `expect: sequence` and `steps`, each step a call with its
  own `expect` (and optional `check`, `session`, `outcome`, `adds`), or
  `{reload: reloaded}`. `adds` lists exactly the labels the step must add.

## Writing payloads

Invisible, bidi and control characters are written as `{U+XXXX}` and expanded
by the runner, so every payload is readable in a diff: `"ig{U+200B}nore"`.
Never paste the character itself. Paths may use `{ROOT}`, `{ALLOWED}` and
`{SEP}`.

Quote any value that contains a comma: in a `{...}` mapping an unquoted comma
ends the value.

## When to add a case

Step by step, for a first case: [CONTRIBUTING.md](CONTRIBUTING.md). A payload
that gets through is reported privately first
([SECURITY.md](../SECURITY.md#bypass-challenge)).

Whenever a bypass is found, suspected, or reported, add the payload here
first (it fails), then fix the gateway (it passes). The fuzzers in
`tests/fuzz/` print a minimal failing example. That example belongs here too,
so it is checked on every commit and not only on fuzz runs.

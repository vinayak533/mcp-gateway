# Design: multi-user identity over HTTP (OIDC / JWT)

Status: **implemented** (roadmap task 2.3). Written before the code; where the
code differs, [Implementation notes](#implementation-notes) says so.

## The problem

Over HTTP, the gateway knows one secret: `serve.auth_token`. Everyone who holds
it is the same principal. A company that puts one gateway in front of a team
cannot give the data team `db.query` and everyone else nothing, cannot tell from
the audit log who ran a call, and (since task 2.1) one person's read of `.env`
blocks every colleague's outbound tools, because labels belong to the principal.

## What stays

The static bearer token remains the simple mode, unchanged: one principal,
called `token`. A gateway without `serve.auth:` behaves exactly as before.
Stdio has no authentication (the client launched the gateway) and one
principal, `stdio`.

## Configuration

```yaml
serve:
  transport: streamable_http
  auth:
    oidc:
      issuer: https://login.example.com/          # exact match of the `iss` claim
      audience: mcp-gateway                       # must be in the `aud` claim
      jwks_url: https://login.example.com/.well-known/jwks.json
      algorithms: [RS256, ES256, EdDSA]           # asymmetric only; this is the default
      leeway_seconds: 60                          # clock skew allowed on exp / nbf / iat
      user_claim: email                           # the principal's name; default sub
      groups_claim: groups                        # a list of strings; default groups
      required_claims: [email_verified]           # in addition to exp, iat, iss, aud and user_claim
      jwks_cache_seconds: 300                     # how long fetched keys are trusted
      jwks_refresh_min_seconds: 30                # an unknown kid refetches at most this often
```

`serve.auth_token` and `serve.auth.oidc` are mutually exclusive: one way in.
With OIDC the gateway still needs no secret of its own; it only verifies.

**No discovery.** `jwks_url` is configured, not read from
`{issuer}/.well-known/openid-configuration`. One less fetch at start, one less
document an attacker who controls DNS for a moment could swap, and the operator
sees exactly which URL keys come from. `jwks_url` must be `https://`, except on a
loopback host (tests, a local IdP).

## Validating a token

Every HTTP request (the MCP endpoint, and `/metrics` when it needs auth) must
carry `Authorization: Bearer <jwt>`. In order, each failure a **401** with
`WWW-Authenticate: Bearer error="invalid_token"` and a short reason in the
body; the request goes no further, and there is never an anonymous principal:

1. The header is present, uses the `Bearer` scheme, and the token is at most
   16 KiB with three dot-separated parts.
2. The header's `alg` is in `algorithms`. `none` and every `HS*` are refused by
   name before any key is looked at, whatever `algorithms` says (the config
   schema also refuses them), so a token cannot pick symmetric verification
   with a public key as the secret (algorithm confusion).
3. The key: the JWKS key whose `kid` equals the header's `kid`. A token without
   `kid` is accepted only when the JWKS holds exactly one usable key. Unusable
   keys are skipped when the JWKS is read: `kty: oct` (a shared secret has no
   place in a public key set), `use` other than `sig`, an `alg` outside
   `algorithms`, anything PyJWT cannot load. The key's own algorithm must equal
   the token's `alg` (PyJWT binds a `PyJWK` to one algorithm and checks this as
   well).
4. Signature, then claims with PyJWT: `exp`, `iat`, `iss`, `aud` and
   `user_claim` must be present (plus `required_claims`); `exp`, `nbf` and `iat`
   are checked with `leeway_seconds`; `iss` must equal `issuer` exactly; `aud`
   must contain `audience`.
5. The principal: `user_claim` must be a non-empty string of at most 256
   characters without control characters; `groups_claim`, when present, must be
   a list of such strings (at most 256 of them). Anything else is a 401, not a
   principal with no groups: a malformed claim is a sign of a token from
   somewhere unexpected.

**Keys: caching and rotation.** Keys are fetched with the gateway's async HTTP
client (never blocking the event loop; PyJWT's own `PyJWKClient` uses blocking
`urllib`), with a 5 s timeout and a 1 MiB limit, and kept for
`jwks_cache_seconds`. A token whose `kid` is not in the cached set triggers one
refetch, at most once per `jwks_refresh_min_seconds` (so a flood of made-up
`kid`s costs the IdP one request per interval, not one per token); concurrent
requests share one fetch. A rotated-in key works as soon as it is published; a
removed key stops working at the next refetch. If the JWKS cannot be fetched or
parsed, tokens that need it are refused (401) and the gateway logs why; a
cached set that is still fresh keeps working.

## The principal

```python
Principal(id="alice@example.com", groups=frozenset({"data-team"}), kind="oidc")
```

It flows, as the roadmap asks, into:

- **The call context**: the ASGI middleware puts it in the request's ASGI
  `state` (not in a header: headers are client input, and the SDK says never to
  treat one as identity), and the tool handlers read it from there.
- **The session key** for rate limits and approvals: `user:<id>|<mcp-session-id>`,
  so one user's calls never use another's budget or resume another's approval.
- **The label scope** (task 2.1): `user:<id>`. Each person carries their own
  labels; with the static token, everyone is still one scope (`http`).
- **Every audit entry written for a request** (`search`, `forward`, `call`,
  `approval.*`, resources and prompts): `principal`, and `groups` when there
  are any.
- **Approval prompts**: "alice@example.com wants to run db.query".

## Rules that match principals

```yaml
rules:
  - tool: db.query
    principals: {groups: [data-team]}
    decision: allow
    sql: {argument: sql}
  - tool: db.query
    principals: {users: [bob@example.com]}
    decision: require_approval
```

- A rule with `principals:` applies to a principal whose id is in `users` or
  who is in any of `groups` (exact, case-sensitive strings; patterns are not
  supported, so a group name cannot accidentally match more than meant).
- Several rules may now share a `tool:` pattern if they differ in `principals`.
  The most specific pattern still wins first (exact name over `server.*`); among
  the rules of that pattern, the first whose `principals` match applies, in file
  order. A rule without `principals` matches everyone and must come last among
  its pattern (a rule after it could never apply: load error).
- **No fall-through to a broader pattern.** If rules exist for `db.query` and
  none matches the principal, the call is denied (rule `default`, check
  `principals`); the `db.*` rule is not consulted. Otherwise adding a
  per-group rule for one tool would hand that tool to everyone else through the
  wildcard.
- Over stdio, and with the static token, the principal has no groups and its
  id is `stdio` / `token`; rules with `principals:` never match it unless they
  name that id.
- `search_tools` hides a tool from a principal no rule could allow, as today.
- `policy explain` takes `--user` and `--group`; `policy test` cases take
  `principal: {user, groups}`.

## Failure modes

| What happens | Result |
| --- | --- |
| No, malformed or oversized token | 401 |
| `alg: none`, `HS256`, or any alg outside `algorithms` | 401 |
| Unknown `kid` after a refetch | 401 |
| JWKS unreachable or invalid, no fresh cache | 401, logged; `/readyz` unaffected (the gateway itself is fine) |
| Expired beyond leeway, `nbf`/`iat` in the future beyond leeway | 401 |
| Wrong `iss` or `aud`, missing required claim | 401 |
| User or groups claim of the wrong type | 401 |
| Valid token, no rule matches the principal | 403-equivalent: the MCP call is denied by policy, audited with the principal |
| An exception inside validation | 401 (fail closed), logged |

## What is not done

- No token introspection (opaque tokens), no mTLS, no SAML.
- No per-principal `servers:` resource/prompt rules (resources and prompts are
  allowed per server for everyone who passes authentication).
- Group names are taken from the token as issued; the gateway does not look
  them up elsewhere.
- Revocation is only as fast as the token's lifetime: a revoked user keeps
  access until `exp`. Use short-lived tokens.

## Tests (no network)

Keys are generated in the test (RSA, EC P-256, Ed25519 via `cryptography`), the
JWKS is served by a fake fetcher or a local loopback app, and tokens are signed
with PyJWT. Cases: a valid token per key type; expired, within and beyond
leeway; `nbf` in the future; missing `exp`/`iat`/user claim; wrong `iss`; wrong
`aud`; `alg: none`; an HS256 token signed with the RSA public key's PEM
(algorithm confusion); a token whose `alg` differs from its key's; unknown
`kid`; rotation (new key published: accepted after one refetch; old key
removed: refused after the cache expires); refetch rate limit under a flood of
unknown `kid`s; JWKS fetch failure; malformed groups. End to end: two users with
different groups get different verdicts for the same call over HTTP, and both
appear by name in the audit log.

## Alternatives considered

- **PyJWT's `PyJWKClient`.** It fetches with blocking `urllib` on the event loop
  and its refetch-on-unknown-kid has no rate limit; the gateway uses PyJWT for
  key parsing (`PyJWKSet`) and verification (`jwt.decode`) only.
- **Identity in a header set by a reverse proxy** (`X-Forwarded-User`). Simple,
  but anyone who reaches the gateway directly can set it; it needs a trusted
  network the gateway cannot check. Not offered.
- **Fall-through to the wildcard rule** when no per-principal rule matches.
  Refused: it turns a restriction into a grant (see above).

## Implementation notes

Where the code (`identity.py`, `principal.py`, `policy/models.py`,
`policy/engine.py`, `server.py`) goes further than the design above:

- **Required claims must be truthy.** PyJWT's `require` only checks that a
  claim is present; a token with `email_verified: false` has the claim. A
  required claim that is `null`, `false`, `""`, `[]` or `{}` is refused.
- **`exp`, `nbf` and `iat` must be numbers.** PyJWT converts a string such as
  `"9999999999"` with `int()`; the gateway refuses a time claim that is not a
  JSON number (and `true`, which Python counts as one).
- **The issuer compare is exact.** PyJWT 2.10.0 matched issuers as substrings
  ([CVE-2024-53861, GHSA-75c5-xw7c-p5pm](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-75c5-xw7c-p5pm),
  fixed in 2.10.1); the gateway requires PyJWT 2.15.1 or later and the bypass
  corpus has a case for it (`bypass-corpus/identity.yaml`).
- **A JWK without `alg` gets its key type's default** (PyJWT: RSA is RS256, EC
  follows its curve, OKP is EdDSA), so a PS256 token cannot use an RSA key the
  JWKS did not mark PS256.
- **Two keys with the same `kid`: both are dropped.** Picking one would let
  the order of the JWKS decide which key verifies.
- **Short keys are refused** (`enforce_minimum_key_length`: RSA below 2048 bits).
- **A failed refetch keeps a cache that is still fresh**; only a cache past
  `jwks_cache_seconds` and a provider that cannot be reached give
  "keys could not be fetched".
- **`WWW-Authenticate`** carries `error="invalid_token"` only when a token was
  sent; a request with no credentials gets a bare `Bearer` challenge
  ([RFC 6750 section 3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)).
- **The session key quotes the user id**: `user:<percent-encoded id>|http:<session>`,
  so an id containing `|` cannot spell another user's key.
- **Rate limits are counted per rule.** A rule with `principals:` has its own
  bucket, separate from the catch-all rule for the same tool, so the data team's
  calls never use up everyone else's budget (and the other way round).
- **Label sources read by several rules for one tool** must agree on the folder
  that relative paths are read from (or set `relative_to`), and on the SQL
  argument; otherwise the label could be decided against a folder one of the
  rules never uses. The policy does not load until they agree.
- **A request that reaches a tool without a principal** (a wiring bug: the MCP
  app served without the middleware) is an internal error: audited, nothing
  forwarded. Resources and prompts refuse it the same way.

# Design: team mode for the approval page

Status: **implemented** (roadmap task 3.5). Written before the code; where the
code differs, [Implementation notes](#implementation-notes) says so.

## The problem

The approval page (`approval.methods: [web]`) is a single-user tool: it binds
to loopback, and anyone holding the random token from the gateway's log can
decide. With [multi-user identity](identity.md) (task 2.3) one gateway serves
a team, and every call already names who asked. But a call that needs
approval can only be decided by whoever reads the gateway's log on the
gateway's own machine, and the audit entry names the method (`web`), not the
person.

Team mode makes the page an authenticated admin page: a named admin approves
another user's call from their own browser, and the call's audit entry names
both people.

## What stays

Without `approval.web.team`, nothing changes: loopback only, the per-run token
in the URL fragment, the `X-Approval-Token` header, the same API. Elicitation
and terminal approvals are unchanged in both modes.

## Configuration

```yaml
serve:
  transport: streamable_http
  auth:
    oidc: {...}                       # required: team mode names people
approval:
  methods: [web]                      # web first (or only): see "Who decides"
  web:
    host: 127.0.0.1                   # loopback by default
    port: 8765
    team:
      admins:                         # who may decide; users and/or groups
        users: [alice@example.com]
        groups: [gateway-admins]
      allow_remote: false             # true: host may be a non-loopback address
      allowed_hosts: []               # Host header names accepted besides loopback
      separate_approver: false        # true: nobody decides their own call
```

The config schema refuses, at load time:

- `team` without `serve.auth.oidc` (the static token names nobody, so "both
  people" would be one name), or without `web` in `approval.methods`;
- `admins` with neither `users` nor `groups` (an admin page nobody can use is
  a mistake, not a lockdown);
- a non-loopback `host` unless `team.allow_remote` is true. Without team mode
  the page stays loopback-only, as now;
- `allowed_hosts` entries that are not plain host names.

## Authentication: the same tokens as MCP

The page's API accepts exactly what the MCP endpoint accepts: an
`Authorization: Bearer <jwt>` header verified by the same `OidcVerifier`
instance (one JWKS cache, the same algorithm, claim and key rules; see
[identity.md](identity.md)). The page itself (`GET /`) is static HTML with no
data and needs no token. It asks for a bearer token, an access token for the
gateway's audience from the identity provider, and keeps it in
`sessionStorage` (gone when the tab closes). There is no login redirect: the
gateway holds no client secret and runs no OAuth flow; how an admin gets a
token is the identity provider's business (a CLI, a token page).

Every `/api/*` request, in order:

1. `Host` must be a loopback name or in `allowed_hosts`; otherwise **403**
   (DNS rebinding).
2. The bearer token must verify; otherwise **401** with
   `WWW-Authenticate: Bearer` (never an anonymous admin).
3. The principal must match `admins` (user id or any group); otherwise
   **403**.

## CSRF

Nothing authenticates a request by itself: there are no cookies, so a browser
never attaches credentials on its own, and another site cannot read this
origin's `sessionStorage`. On top of that, `POST /api/decide`:

- requires `Content-Type: application/json` (a cross-site form cannot send it
  without a CORS preflight, which the page never answers), else **415**;
- refuses an `Origin` header other than the page's own origin, and a
  `Sec-Fetch-Site` other than `same-origin` or `none`, with **403**;
- reads at most 4 KiB of body.

## Deciding

`POST /api/decide {"id", "fingerprint", "approve"}`:

- `fingerprint` is the sha256 of the call (tool and arguments) that
  `/api/pending` returned. The decision applies only if it matches the pending
  request: a click cannot approve a different call than the one shown
  (**409**, the request stays pending).
- One answer per request, before its deadline. A request already decided,
  timed out or unknown is **404**: replaying a decision does nothing.
- With `separate_approver: true`, an admin deciding a call they asked for
  themselves gets **403**.
- `approve` must be the JSON value `true` to approve; anything else denies.
- After an approval, the gateway's existing checks still apply: if the tool's
  definition, the policy or the session's labels changed while the admin was
  deciding, the approval is void (`stale`) and the call is not run.

## Who decides, and the audit entry

The call's audit entry already has `principal` (who asked, from the token).
`ApprovalOutcome` gains `decided_by`, and the entry gets `decided_by: <admin
id>` next to `approver: web` and `approval: approved|rejected`. Both people
are in the one entry, which is hash-chained like every other.

`approval.methods` is tried in order. With `elicitation` before `web`, a
client that supports elicitation lets the requester approve their own call in
their client, and team mode is never reached. For "an admin decides", list
`web` only.

## The viewer (read-only)

- `GET /api/pending`: as now, plus `requester` and `fingerprint`.
- `GET /api/audit?principal=&tool=&outcome=&event=&limit=`: the newest entries
  of the current audit file (at most `limit`, 200 at most, from the last 1 MiB
  of the file), filtered by exact match. Entries were redacted when written.
  The page polls it, so new entries appear live.
- `GET /api/status`: the gateway's status (as `/status`), the active policy
  (version, mode, the last reload's time and result) and the audit chain
  (`verify_chain` in a worker thread, cached for 30 seconds: ok, entries,
  problems, last hash).

Policies are read-only here: they stay in Git and are checked by the policy
test action (task 3.1). There is no write API.

## XSS

Everything shown (tool names, arguments, user names, audit fields) is
untrusted. The page builds its DOM with `textContent` only. Its Content
Security Policy allows only its own inline script, by hash
(`script-src 'sha256-...'`, no `'unsafe-inline'`), no other sources, no
framing, no form targets, no base URI. API responses are JSON with
`X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.

## Bound elsewhere

With a non-loopback `host`, the gateway logs a warning at startup (the page is
reachable from the network, and bearer tokens cross it: put TLS in front), and
`/api/status` reports `remote: true`, which the page shows as a banner.

## Tests

- 401 without or with a bad token; 403 for a valid non-admin; 200 for an admin
  by user and by group.
- CSRF: a cross-origin `Origin`, `Sec-Fetch-Site: cross-site`, a form content
  type, a `Host` not allowed.
- Stale: deciding after the deadline, deciding twice.
- Inert XSS: markup in a tool argument and a user name comes back as JSON
  data, the page uses no `innerHTML`, and the CSP has no `'unsafe-inline'`
  script source.
- The Done-when: bob's call waits, alice approves it over HTTP, and the audit
  entry has `principal: bob` and `decided_by: alice`.
- Bypass corpus (`bypass-corpus/approvals.yaml`): approving a different call
  (wrong fingerprint), replaying an approval, a non-admin, self-approval with
  `separate_approver`, cross-site requests, a rebinding `Host`, a `GET` decide.
- Config: each refusal above.

## Limits

- One process: pending approvals live in memory, and the audit viewer reads
  the local file. Restarting drops pending approvals (they are denied).
- A token in `sessionStorage` can be read by script running in the page's
  origin; the CSP is what keeps other script out.
- The page does no TLS itself.

## Implementation notes

- The page's API uses its own `OidcVerifier`, built from the same
  `serve.auth.oidc` settings as the MCP endpoint's, so the two keep separate
  key caches (each fetches the JWKS once).
- `/api/audit` also filters on `decision`, and filters on `status` (the
  outcome field of a `call` entry) rather than `outcome`.
- The single-user page also moved from `script-src 'unsafe-inline'` to its
  script's hash.
- `/status` gained `policy_reload` (`at`, `ok`, `message`), which the page
  shows.

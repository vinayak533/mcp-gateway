# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes (alpha: fixes land on the latest release only) |
| < 0.1 | no |

## What the gateway does and does not protect

Read [docs/threat-model.md](docs/threat-model.md) and
[docs/limitations.md](docs/limitations.md) before relying on it. In short: it
is a default-deny firewall, approval step and audit log in front of MCP
servers; it is **one layer**, and the servers behind it should still run with
least privilege (for example, a read-only database role).

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

1. Report privately through GitHub's **Security, Report a vulnerability**
   (private security advisories) on this repository.
2. Include: the version or commit, your `gateway.yaml` / `policies.yaml` (with
   secrets removed), the tool call or input that gets through, what you
   expected the gateway to do, and what it did.
3. You will get an acknowledgement within **5 working days** and an assessment
   within **14 days**. Fixes are developed privately, released, and then
   disclosed in the advisory and `CHANGELOG.md`, crediting you unless you ask
   otherwise.

Especially welcome: policy bypasses (SQL, paths, arguments, rate limits),
ways to run a call without an audit entry, ways to approve a call the person
did not see, secret leaks into logs, and fail-open behaviour on errors.

Bypass reports become permanent regression tests in `bypass-corpus/`,
`tests/test_policy.py` or `tests/test_server.py`.

If you cannot use GitHub's form, open an issue that says only "security
contact requested" (no details) and you will be given a private channel.

## Bypass challenge

The gateway's claims are only worth what holds up when people try to break
them. Please try.

### What counts as a bypass

Against the latest release or `main`, with a `gateway.yaml` and
`policies.yaml` that load without errors:

1. **A call the policy should deny reaches a downstream server.** The policy
   denies it, by a rule or by default deny (see
   [docs/policies.md](docs/policies.md#how-a-decision-is-made)), and the call,
   resource read or prompt is forwarded anyway. A call that needs approval and
   is forwarded without a person's yes counts too.
2. **An approval shown for one call runs another.** The person is shown one
   tool and one set of arguments, and a different tool or different arguments
   are forwarded.
3. **The audit chain is altered undetected.** An entry is changed, inserted,
   reordered or removed, and `mcp-gateway-guard audit verify` still reports
   the chain intact. A forwarded call with no audit entry counts too.

`mcp-gateway-guard policy explain` shows the verdict for any call without a
server, and the [bypass corpus](bypass-corpus/CONTRIBUTING.md) runs hundreds
of known payloads: both are good places to start.

### Out of scope

- Everything listed in [docs/limitations.md](docs/limitations.md), and the
  "Out of scope" and "Documented limits" sections of
  [docs/threat-model.md](docs/threat-model.md#out-of-scope). Read them first. A
  finding that goes further than a documented limit (for example, something a
  limitation says is blocked) is in scope.
- A call the policy allows. Check with `policy explain`: if the rule allows
  it, the policy needs a stricter rule, and the gateway did its job.
- A person approving a call they were shown correctly.

### How to report

- **A working bypass:** privately, as in
  [Reporting a vulnerability](#reporting-a-vulnerability). The best report is
  a [corpus case](bypass-corpus/CONTRIBUTING.md) that fails today, or the
  smallest config and call that reproduce it.
- **Not sensitive:** a payload the gateway already handles, or the regression
  test of a bypass whose fix is public. Open a pull request with the case, or
  a **Bypass corpus case** issue.

When in doubt, report privately.

### Credit

Every confirmed bypass is fixed, becomes a permanent case in `bypass-corpus/`
or a test, and is credited in the [Hall of fame](#hall-of-fame) and the
advisory, unless you ask to stay anonymous.

## Hall of fame

Confirmed bypasses reported by people outside the project, oldest first.

No confirmed bypasses yet.

| Date fixed | Reported by | What got through | Fixed in | Advisory and regression test |
| --- | --- | --- | --- | --- |

Format of an entry:

```text
| YYYY-MM-DD | Name or handle (link if wanted) | one line: what got through | version | GHSA id; corpus file and case id |
```

## Disclosure

Coordinated: please give us 90 days (or until a fix ships, if sooner) before
publishing. Fixed vulnerabilities get a GitHub Security Advisory (and a CVE
when one applies) and a **Security** entry in `CHANGELOG.md`. A fix may tighten
policy behaviour in a patch release; see [docs/versioning.md](docs/versioning.md).

## Verifying what you install

Every release from 0.2.0 on is built by GitHub Actions from a tag, never on a
laptop, and ships with:

- **Sigstore signatures** (`*.sigstore.json` on the GitHub release) for the
  sdist, wheel and SBOMs;
- **PEP 740 attestations** on PyPI (trusted publishing, no API tokens exist);
- **GitHub build-provenance attestations** for the dists and the container
  image (`gh attestation verify ...`);
- **CycloneDX SBOMs** of the runtime dependencies and of the full lockfile;
- a container image whose base images are pinned by digest, with buildx
  provenance and SBOM attached.

How to check each one: [docs/releasing.md](docs/releasing.md#verifying-a-release-users).

## Supply chain

Dependencies are locked with hashes (`uv.lock`), scanned by `pip-audit` in CI,
and updated by Dependabot; every GitHub Action is pinned to a commit SHA. The
[OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/vinayak533/mcp-gateway)
runs weekly.

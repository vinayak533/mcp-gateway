# Releasing

Pushing a `vX.Y.Z` tag runs [.github/workflows/release.yml](../.github/workflows/release.yml):

1. **build**: checks the tag matches `__version__`, `pyproject.toml`,
   `npm/mcp-gateway-guard/package.json`, `server.json` and a `## [X.Y.Z]` heading in CHANGELOG.md;
   builds the sdist and wheel; installs the wheel in a clean venv from the hashed
   lockfile and runs `--check --json` and `doctor --json`; writes two CycloneDX
   SBOMs (`mcp-gateway-guard-X.Y.Z.cdx.json`: what `pip install mcp-gateway-guard` gets;
   `-locked.cdx.json`: the whole lockfile).
2. **sign**: Sigstore signs the dists and SBOMs (keyless, bound to this
   workflow's identity) and creates GitHub build-provenance and SBOM attestations.
3. **github-release**: the release page with dists, `.sigstore.json` bundles
   and SBOMs.
4. **testpypi** / **pypi**: trusted publishing (no API token) with PEP 740
   attestations; each runs only when its repository variable is `true`, and
   `pypi` waits for the `pypi` environment's reviewers.
5. **image**: `ghcr.io/vinayak533/mcp-gateway-guard:X.Y.Z` and `:X.Y`, linux/amd64 +
   linux/arm64, with buildx provenance and SBOM and a GitHub attestation.

## One-time setup

1. **PyPI trusted publisher.** Log in at https://pypi.org, open
   *Your account > Publishing > Add a new pending publisher* and enter:
   PyPI project name `mcp-gateway-guard`, owner `vinayak533`, repository `mcp-gateway`,
   workflow `release.yml`, environment `pypi`. (The name was free on 2026-11-11.
   A pending publisher reserves it on the first upload.)
2. **TestPyPI** (recommended for the first release): the same at
   https://test.pypi.org with environment `testpypi`.
3. **GitHub environments** (*Settings > Environments*): create `pypi` (add
   yourself as a required reviewer; deployment branches and tags: `v*`) and
   `testpypi`.
4. **Repository variables** (*Settings > Secrets and variables > Actions >
   Variables*): `PUBLISH_TO_TESTPYPI=true` for a dry run; `PUBLISH_TO_PYPI=true`
   when ready.
5. **Packages**: after the first image push, set the `mcp-gateway-guard` package on
   ghcr.io to public if you want anonymous pulls.
6. **Scorecard**: the repository must be public for the badge; enable branch
   protection on `main` (required reviews, status checks) for a higher score.

## Each release

```bash
# 1. Bump the version in three places, move [Unreleased] to [X.Y.Z] - YYYY-MM-DD
#    in CHANGELOG.md and add the compare link at the bottom.
#    src/mcp_gateway/__init__.py, pyproject.toml, npm/mcp-gateway-guard/package.json,
#    server.json (both "version" fields)
make lock && make check            # uv.lock records the project version
git commit -am "Release X.Y.Z"
# 2. Merge to main, then tag the merge commit:
git tag -s vX.Y.Z -m "mcp-gateway-guard X.Y.Z"   # -a if you do not sign tags
git push origin vX.Y.Z
# 3. Watch the run; approve the `pypi` environment when testpypi looks right.
# 4. Once X.Y.Z is on PyPI: Actions > MCP Registry > Run workflow, tag vX.Y.Z.
```

## MCP Registry

[.github/workflows/mcp-registry.yml](../.github/workflows/mcp-registry.yml)
publishes `server.json` to the [official MCP Registry](https://registry.modelcontextprotocol.io)
as `io.github.vinayak533/mcp-gateway-guard`. The registry stores metadata only
and verifies two things: GitHub OIDC from this repository proves the
`io.github.vinayak533/` namespace (no token or secret), and the PyPI release
must exist with `mcp-name: io.github.vinayak533/mcp-gateway-guard` in its
description, which is the comment near the top of README.md. PyPI fixes a
release's description at upload, so that line must be in the README before the
tag. The workflow checks both before it publishes.

Check the result:
`curl "https://registry.modelcontextprotocol.io/v0/servers?search=mcp-gateway-guard"`
(a search for the full name, with its `/`, finds nothing).

## Glama

`glama.json` names the GitHub users who maintain the
[Glama](https://glama.ai/mcp/servers) listing; Glama reads it when a maintainer
claims the server there. After changing it, claim the server again so Glama
picks up the change.

For the first release, run with only `PUBLISH_TO_TESTPYPI=true`, check
`pip install -i https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ mcp-gateway-guard`,
then set `PUBLISH_TO_PYPI=true` and re-run the failed/skipped `pypi` job
(re-running a tagged workflow does not need a new tag).

## Verifying a release (users)

```bash
# Sigstore signature of a downloaded file:
python -m pip install sigstore
python -m sigstore verify github mcp_gateway_guard-X.Y.Z-py3-none-any.whl \
  --bundle mcp_gateway_guard-X.Y.Z-py3-none-any.whl.sigstore.json \
  --repository vinayak533/mcp-gateway --ref refs/tags/vX.Y.Z

# GitHub attestations (build provenance) of a file or the image:
gh attestation verify mcp_gateway_guard-X.Y.Z-py3-none-any.whl --repo vinayak533/mcp-gateway
gh attestation verify oci://ghcr.io/vinayak533/mcp-gateway-guard:X.Y.Z --repo vinayak533/mcp-gateway
```

PyPI shows the PEP 740 attestations on each file's page ("Provenance").

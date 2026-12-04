# Setup commands

Install with `install.sh` / `install.ps1` (see the README), or
`uv tool install mcp-gateway-guard`. Everything here also runs as `uvx mcp-gateway-guard <command>`
`pipx run mcp-gateway-guard <command>` or `npx -y mcp-gateway-guard <command>`.
From a checkout, `python -m mcp_gateway <command>` is the same program.

| Command | Does |
| --- | --- |
| `mcp-gateway-guard` (no command) | serves MCP over stdio; what a client runs |
| `mcp-gateway-guard init` | imports servers from your clients, writes `gateway.yaml` and a starter policy, offers to rewrite the clients |
| `mcp-gateway-guard install --client <name>` | adds the gateway to one client (`--print`: only show the snippet) |
| `mcp-gateway-guard undo` | restores the client files `init` / `install` changed |
| `mcp-gateway-guard doctor` | checks the setup; `--json` for tooling |
| `mcp-gateway-guard migrate` | updates `gateway.yaml` / `policies.yaml` to the current schema |
| `mcp-gateway-guard models download` / `status` | the semantic search model |

These commands talk to a person and print to stdout. When serving, stdout is
the MCP protocol stream and every message goes to stderr.

## Installer options

`install.sh` (macOS, Linux) and `install.ps1` (Windows) read these environment
variables. Arguments after `sh -s --`, or `.\install.ps1 -InitArgs ...`, are
passed to `init` (`--yes`, `--client claude-code`, `--template filesystem`).

| Variable | Effect |
| --- | --- |
| `MCP_GATEWAY_GUARD_SOURCE` | what to install: a package spec, a wheel, a folder or a git URL (default: the checkout the script runs from, else PyPI) |
| `MCP_GATEWAY_GUARD_VERSION` | a version from PyPI, such as `0.1.0` (default: the latest) |
| `MCP_GATEWAY_GUARD_NO_MODEL=1` | skip the model download (search uses keywords until the gateway downloads it) |
| `MCP_GATEWAY_GUARD_NO_INIT=1` | skip `init` and `doctor` |
| `MCP_GATEWAY_GUARD_NO_MODIFY_PATH=1` | do not add uv's tool folder to your shell profile |

Without a terminal (CI), `init` runs with `--yes --no-rewrite`: the gateway's
files are written and client configs are left alone.

## Where files live

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| `gateway.yaml`, `policies.yaml` | `%APPDATA%\mcp-gateway` | `~/Library/Application Support/mcp-gateway` | `$XDG_CONFIG_HOME/mcp-gateway` (`~/.config/...`) |
| audit log, client backups | `%LOCALAPPDATA%\mcp-gateway` | `~/Library/Application Support/mcp-gateway` | `$XDG_STATE_HOME/mcp-gateway` (`~/.local/state/...`) |
| embedding model (deletable) | `%LOCALAPPDATA%\mcp-gateway\Cache` | `~/Library/Caches/mcp-gateway` | `$XDG_CACHE_HOME/mcp-gateway` (`~/.cache/...`) |

`MCP_GATEWAY_HOME=<dir>` puts all three in one folder. A source checkout uses
its own `config/` and `.cache/models` instead. The gateway never reads a
config from the current directory: clients start MCP servers inside your
project, and a cloned repository must not be able to choose the commands the
gateway runs or the policy it enforces.

## `init`

```bash
mcp-gateway-guard init                 # asks before each step
mcp-gateway-guard init --yes           # answers yes to everything (scripts, CI)
mcp-gateway-guard init --single-file   # the policy goes in gateway.yaml under `policies:`
mcp-gateway-guard init --client cursor --client vscode   # only these clients
mcp-gateway-guard init --no-rewrite    # import, but leave the client configs alone
mcp-gateway-guard init --discover      # start each server once, list its tools in the policy
mcp-gateway-guard init --config-dir ./somewhere          # write the files elsewhere
mcp-gateway-guard init --template filesystem --template sqlite=notes   # built-in policy templates
```

1. **Detects** each client's config (below) that exists. A file that cannot
   be parsed is reported and skipped; nothing stops.
2. **Imports** their servers into `gateway.yaml`. Names become valid gateway
   names (`Weather Server` becomes `weather_server`); the same server in two
   clients is imported once; a server from a project config (`.mcp.json`,
   `.vscode/mcp.json`, ...) runs in that project's folder. `$` keeps its
   meaning: Claude Code's `${VAR}` stays `${VAR}`, VS Code / Cursor's
   `${env:VAR}` becomes `${VAR}` and `${workspaceFolder}` the folder, and a
   literal `$` elsewhere is written `$$`. Variables that are referenced but not
   set are listed, because the gateway will not start without them.
   Not imported, with the reason shown: servers on the old SSE transport,
   Zed extension servers, entries with neither a command nor a URL, and the
   gateway itself.
3. **Writes a starter policy**: default deny, and one
   `<server>.*: require_approval` rule per imported server, so every call
   waits for your yes until you give trusted tools their own `allow` rules.
   With `--discover`, each server's tools are listed as commented-out rules.
   `--template NAME[=SERVER]` (repeatable) gives a server a built-in template
   instead: `filesystem`, `github`, `postgres`, `sqlite`, `slack` or `fetch`
   (see [policies.md](policies.md#templates)). Without `=SERVER` it applies to
   each imported server that runs that template's package; `filesystem` is
   scoped to `--project` (default: the current folder). A template that
   matches no server is an error, and nothing is written.
4. **Offers to rewrite** each client config it imported from so that the
   gateway is its only MCP server. Only the server key changes
   (`mcpServers`, `servers` or `context_servers`); the rest of the file is
   kept. Servers that could not be imported are named before you answer.

Existing `gateway.yaml` / `policies.yaml` are only replaced after a yes (or
with `--force`), and are kept as `<name>.bak-<time>`.

The client entry starts the gateway with an absolute `--config` path, so it
finds the same files wherever the client launches it. It runs the interpreter
that ran `init`, or `uvx mcp-gateway-guard` / `pipx run mcp-gateway-guard` when `init` itself
ran from a throwaway uvx or pipx environment.

## Clients

| `--client` | Config files read (user, then project) | Key |
| --- | --- | --- |
| `claude-desktop` | `%APPDATA%\Claude\claude_desktop_config.json`, `~/Library/Application Support/Claude/...`, `~/.config/Claude/...` | `mcpServers` |
| `claude-code` | `~/.claude.json`; `.mcp.json` in the project | `mcpServers` |
| `cursor` | `~/.cursor/mcp.json`; `.cursor/mcp.json` | `mcpServers` |
| `vscode` | `<Code user folder>/mcp.json`; `.vscode/mcp.json` | `servers` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` |
| `zed` | `%APPDATA%\Zed\settings.json`, `~/.config/zed/settings.json`; `.zed/settings.json` | `context_servers` |
| `cline` | `<Code user folder>/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | `mcpServers` |

The project files are looked for in the current directory. JSON with comments
and trailing commas (VS Code, Zed, Cursor) is read; a rewritten file is plain
JSON, so its comments survive only in the backup (and `undo` restores them).

`install` writes the user-level file, except for Claude Code, where it writes
the project's `.mcp.json` (`--scope user|project` chooses). It adds the gateway
next to the existing servers and warns that the agent can still use those
directly; `--only` removes them (they stay in the backup). A `.mcp.json` that
is committed to git now contains a path on your machine: prefer
`--scope user` for Claude Code if the file is shared.

## `undo`

Every `init` / `install` run that changes a client file records it first:
`<state folder>/backups/<time>-<command>/manifest.json` plus a copy of each
original. `mcp-gateway-guard undo` reverts the latest run that is not undone yet (run
it again for the one before); `mcp-gateway-guard undo --list` shows them all.

- A file nobody changed since is restored byte for byte, comments included.
- A file edited since gets only its server key back, so your later edits stay.
- A file the command created is removed (or, if edited since, just loses the
  gateway entry).

## `doctor`

```bash
mcp-gateway-guard doctor              # readable report; exit 1 if anything fails
mcp-gateway-guard doctor --json       # {"ok": bool, "checks": [{id, title, status, summary, details, fix}]}
mcp-gateway-guard doctor --no-servers --no-model --timeout 10
```

| Check | Fails / warns when |
| --- | --- |
| Python | older than 3.11 |
| Configuration | the files do not load (the full error report is shown); warns with no servers or no policy file |
| Server `<name>` (each) | it does not start, complete the MCP handshake and list its tools within `--timeout`; warns when a tool that looks like it runs commands is allowed without approval |
| Search model | not downloaded (search matches keywords until it is) |
| Ports | the Streamable HTTP port or the web-approval port is taken |
| File permissions | the audit log folder is not writable (calls would be denied); on Linux/macOS, the config is writable by other users |
| Bypass | a client has MCP servers next to the gateway; no client starts the gateway; a client has its own shell tool (Claude Code: unless `Bash` is denied in `.claude/settings.json`); a downstream server looks like a shell |

When no `--config` is given, doctor checks the file your clients actually
start the gateway with (from their `--config` argument), and says so.

## `migrate`

Both files carry `version: 1`. A file without `version:` predates the field
and is version 1 in content; `migrate` writes the number in by editing that
one line, so comments and layout are kept, and keeps the original as
`<name>.bak-<time>`. A file from a newer mcp-gateway-guard is refused with "upgrade
mcp-gateway-guard". `--dry-run` shows what would change. Later schema changes will add
steps here; a step that restructures data re-writes the file and says so.

## The search model

Semantic search uses `BAAI/bge-base-en-v1.5` (about 210 MB). The gateway does
not wait for it:

- On start it loads the model from the cache if it is there.
- If not, search matches keywords (BM25 over tool names, descriptions and
  parameters), and the model downloads in a background thread, with a progress
  line in the log every 5 seconds. When it is ready, search switches to
  semantic without a restart (`gateway://status` shows `search.mode`).
- If the download fails (offline, a proxy), search stays on keywords, the log
  says so and what to do, and the next start tries again.
- `search.allow_download: false` never touches the network: keyword search
  unless the model is already cached.
- `mcp-gateway-guard models download` fetches it in the foreground with a progress
  bar; `mcp-gateway-guard models status` says whether it is there (exit 1 if not).

## Startup and troubleshooting

- **The client starts before the servers.** The gateway answers its MCP client
  at once and connects downstream servers in the background (Claude Code gives
  a server 5 s, `MCP_CONNECT_TIMEOUT_MS`). A call that arrives first waits up to
  45 s for its server; `search_tools` says which servers are still connecting.
- **Claude Code shows no gateway tools.** Its entry needs `"alwaysLoad": true`
  (what `init` writes): otherwise Claude Code hides MCP tools behind its own
  tool search and the agent may never look.
- **`npx` servers on first run** download before they answer; such servers get
  at least 180 s to connect. If npm reports `ENOENT` for a `package.json` under
  `_npx`, an earlier download was interrupted: delete the `_npx` folder in npm's
  cache (`npm config get cache` shows where; `npm cache clean` does not touch it).
- **Slow first start under `PYTHONDONTWRITEBYTECODE`**: install with
  `--compile-bytecode` (the installers and the configs `init` writes do).

## Why the npm package is only a launcher

The launcher exists for clients and users who only know how to launch npm
packages. Rewriting the gateway in TypeScript would mean two implementations
of the firewall, and shipping a Python runtime inside an npm package is large
and platform-specific. So the npm package is 60 lines of JavaScript with no
dependencies: it runs `uvx --from mcp-gateway-guard==<same version> mcp-gateway-guard` (or
`pipx run --spec ...`) with stdin, stdout and stderr passed through, forwards
signals and the exit code, and, if neither uv nor pipx is installed, says how
to get uv and exits with 127. The two packages are versioned together.

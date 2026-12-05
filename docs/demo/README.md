# The 30-second demo

`demo.tape` is a [VHS](https://github.com/charmbracelet/vhs) script. VHS types
the commands into a real terminal and records it as `demo.gif`. Every command
runs for real, against the example SQLite server
([`examples/sqlite_server.py`](../../examples/sqlite_server.py)).

| # | Command typed | What the viewer sees |
| --- | --- | --- |
| 1 | `mcp-gateway-guard policy explain filesystem.read_text_file path=.env` | `verdict DENY`: the filesystem template refuses `.env` by name. Nothing runs. |
| 2 | `agent sqlite.run_query sql="DROP TABLE notes"` | Denied, naming the rule and the check: `rule 'sqlite.run_query', check sql`. |
| 3 | `agent --approve sqlite.add_note title=standup body="Ship the demo"` | The gateway asks a person, shows the exact arguments, gets a yes, and the note is written. |
| 4 | `mcp-gateway-guard audit verify` | `OK: the chain is intact`. |

## Record it

From the repository root, after `make setup` (Windows: `.\make.ps1 setup`):

```bash
make demo            # Windows: .\make.ps1 demo
```

This runs `vhs docs/demo/demo.tape` and writes `docs/demo/demo.gif`. It needs:

- **VHS** and **ffmpeg** on `PATH`
  ([install VHS](https://github.com/charmbracelet/vhs#installation)). Without
  VHS, `make demo` prints that link and exits with status 1.
- **bash.** The tape sets `Set Shell bash`. On Windows, `.\make.ps1 demo` puts
  Git for Windows' bash first on `PATH`, because `bash` there is often WSL's
  (`C:\Windows\System32\bash.exe`). The demo is not tested with WSL's bash.

By the tape's own timings (typing at 30 ms a character, a 3 to 4 second pause
after each step) the visible part is roughly 30 seconds; this has not been
measured on a recording. The setup is hidden (`Hide` / `Show` in the tape).

`demo.gif` is not in the repository yet: recording it is the maintainer's step
(ROADMAP.md, task 1.2). `.gitignore` ignores `*.gif` except this one file, so
`git add docs/demo/demo.gif` works once it exists.

## What runs, and what it never touches

Before showing anything, the tape runs `source docs/demo/setup.sh` (hidden).
That script:

1. puts the project's `.venv` first on `PATH`;
2. unsets every `MCP_GATEWAY_*` variable in that shell, so your own overrides
   (for example `MCP_GATEWAY__AUDIT__PATH`) cannot reach the demo;
3. makes a new temporary folder (`mktemp -d`) and writes a `gateway.yaml` and
   `policies.yaml` there with `python scripts/demo.py setup`;
4. exports `MCP_GATEWAY_CONFIG`, `MCP_GATEWAY_POLICIES` and `MCP_GATEWAY_HOME`
   pointing into that folder, so `mcp-gateway-guard` reads the demo's files,
   not yours;
5. starts that gateway in the background with `python scripts/demo.py start`
   and waits for `/readyz`.

The demo's gateway:

- runs one downstream server, the example SQLite server, with its database in
  the temporary folder;
- uses the SQLite rules of the shipped example policy
  ([`config/policies.yaml`](../../config/policies.yaml): SELECT only,
  `add_note` needs approval) and the built-in `filesystem` template for an empty
  `project/` folder. The filesystem server is defined but disabled: step 1 only
  asks the policy, so Node is not needed;
- listens on `127.0.0.1` on a free port, with a random bearer token;
- writes its audit log, its log and the database into the temporary folder;
- never downloads a model (`search.allow_download: false`, empty model cache).

Your own `gateway.yaml`, `policies.yaml` and audit log are not read or written.
The folder is kept afterwards so you can look at it; `demo_stop` (the tape's
last, hidden line) stops the gateway and prints the folder's path.

## How the approval is given without a person

`agent` is a shell function from `setup.sh` that runs `python scripts/demo.py
agent`. It is a small MCP client standing in for Claude Code or Cursor: it
connects to the demo's gateway over Streamable HTTP and sends one
`call_tool`.

The demo's gateway asks for approvals through the client (`approval.methods:
[elicitation]`), as it would inside Claude Code. When the gateway asks, `agent`
prints the question exactly as the gateway sent it. Then:

- with `--approve`, it answers *accept, approve: true*, which is what a person
  clicking Approve in their client sends;
- without it, it answers *decline*, and the call is not run.

Nothing in the gateway changes for the demo. The approval goes through the
same code path and is audited the same way (`approval.requested`, then
`approval_pending`, `forward`, `ok`). The flag only decides what the stand-in
client answers.

## Run it by hand, without VHS

In bash, from the repository root:

```bash
source docs/demo/setup.sh
mcp-gateway-guard policy explain filesystem.read_text_file path=.env
agent sqlite.run_query sql="DROP TABLE notes"
agent --approve sqlite.add_note title=standup body="Ship the demo"
mcp-gateway-guard audit verify
demo_stop
```

Output of a run on Windows 11 with Git Bash, 2026-12-05. The temporary
folder is shortened to `<demo>`. The correlation ids, port, process id, time
and hash change on every run.

```text
$ source docs/demo/setup.sh
demo: gateway ready on http://127.0.0.1:59287/mcp (pid 684)
demo: ready in <demo>

$ mcp-gateway-guard policy explain filesystem.read_text_file path=.env
policy     <demo>\policies.yaml
tool       filesystem.read_text_file
arguments  {"path": ".env"}
rule       exact rule 'filesystem.read_text_file'
checks
  FAIL  paths[0]: '.env' is off-limits (denied name '.env')
verdict    DENY
decided by rule 'filesystem.read_text_file', check paths[0]
reason     '.env' is off-limits (denied name '.env')

$ agent sqlite.run_query sql="DROP TABLE notes"
agent -> gateway: call_tool sqlite.run_query {"sql": "DROP TABLE notes"}
gateway -> agent: not run
  | Denied by the gateway policy (rule 'sqlite.run_query', check sql): DROP statements are not
  |   allowed (allowed: select). sqlite.run_query was not run. Do not retry the same call; tell the
  |   user it was blocked.
  | (mcp-gateway error denied; correlation id: 4225ff30dd524834)

$ agent --approve sqlite.add_note title=standup body="Ship the demo"
agent -> gateway: call_tool sqlite.add_note {"title": "standup", "body": "Ship the demo"}
gateway -> person: approval needed
  | mcp-gateway: approval needed (request eb5b80df)
  | Tool: sqlite.add_note
  | Policy rule: sqlite.add_note (Writes to the database.)
  | Arguments (exactly what will be sent):
  | {
  |   "body": "Ship the demo",
  |   "title": "standup"
  | }
  |
  | Approve this call?
person -> gateway: yes (--approve)
gateway -> agent: ok
  | {
  |   "id": 2,
  |   "title": "standup",
  |   "body": "Ship the demo",
  |   "created_at": "2026-12-05T17:47:16+00:00"
  | }

$ mcp-gateway-guard audit verify
1 file(s), 8 entries, oldest first:
  <demo>\audit\audit.jsonl
OK: the chain is intact. Last hash: 77662295ff769069b4fcd23e01c679114e55b269de868122937a5c2d65b8903b
(The chain alone cannot show that the newest entries were removed: keep the last hash somewhere else and pass it to --expect later.)

$ demo_stop
demo: gateway stopped; files kept in <demo>
```

Without `--approve`, step 3 ends like this, and the table is unchanged:

```text
person -> gateway: no (pass --approve to say yes)
gateway -> agent: not run
  | Not run: sqlite.add_note needs human approval and it was not given (rejected). Do not retry
  |   unless the user asks you to.
```

## Tested without VHS

[`tests/test_demo.py`](../../tests/test_demo.py) reads the commands from
`demo.tape`, so the tape and the test cannot drift apart:

- it replays every line the tape types, in order, in one bash process
  (`source docs/demo/setup.sh`, the four commands, `demo_stop`), with
  `MCP_GATEWAY__*` overrides set that would break the demo if `setup.sh` let
  them through. It is skipped where there is no bash (on Windows: no Git for
  Windows);
- it runs the four commands one by one through `python -m mcp_gateway` and
  `scripts/demo.py agent`, everywhere, and checks that without `--approve`
  the write is refused;
- it checks what each step must show, that the `notes` table still exists
  with the approved note in it, and the audit log's call statuses
  (`denied`, `approval_pending`, `ok`).

```bash
.venv/bin/pytest tests/test_demo.py      # Windows: .venv\Scripts\pytest tests\test_demo.py
```

## If a recording fails

VHS stops when a `Wait` does not see what it expects in time (120 s for the
setup, 60 s per step). The gateway's log is `gateway.log` in the temporary
folder that `setup.sh` printed; `python scripts/demo.py start` also prints its
last lines when the gateway does not start.

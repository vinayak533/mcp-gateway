# veto-mcp (npm launcher)

`npx -y veto-mcp` starts the [veto-mcp](https://github.com/vinayak533/mcp-gateway)
MCP security gateway. The gateway is a Python package; this npm package only
launches it:

```
uvx --from veto-mcp==<this version> veto-mcp <your arguments>
```

or, if uv is not installed, `pipx run --spec veto-mcp==<this version> veto-mcp`.
stdin, stdout and stderr are passed straight through, so it behaves exactly
like the Python command. You need [uv](https://docs.astral.sh/uv/) (or pipx)
and Python 3.11+; nothing is installed globally.

```json
{ "mcpServers": { "veto-mcp": { "command": "npx", "args": ["-y", "veto-mcp"] } } }
```

The npm version and the Python version are released together and pinned to
each other. If you have uv, `uvx veto-mcp` is the same thing with one less
runtime.

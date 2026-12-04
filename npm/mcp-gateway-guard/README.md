# mcp-gateway-guard (npm launcher)

`npx -y mcp-gateway-guard` starts the [mcp-gateway-guard](https://github.com/vinayak533/mcp-gateway)
MCP security gateway. The gateway is a Python package; this npm package only
launches it:

```
uvx --from mcp-gateway-guard==<this version> mcp-gateway-guard <your arguments>
```

or, if uv is not installed, `pipx run --spec mcp-gateway-guard==<this version> mcp-gateway-guard`.
stdin, stdout and stderr are passed straight through, so it behaves exactly
like the Python command. You need [uv](https://docs.astral.sh/uv/) (or pipx)
and Python 3.11+; nothing is installed globally.

```json
{ "mcpServers": { "mcp-gateway-guard": { "command": "npx", "args": ["-y", "mcp-gateway-guard"] } } }
```

The npm version and the Python version are released together and pinned to
each other. If you have uv, `uvx mcp-gateway-guard` is the same thing with one less
runtime.

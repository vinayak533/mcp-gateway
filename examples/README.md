# examples

Ready-to-copy setups, and small servers to try the gateway on.

| Folder or file | What it is |
| --- | --- |
| [`agents/`](agents) | agents built with CrewAI, LlamaIndex, OpenAI Agents and the Vercel AI SDK, each talking to the gateway |
| [`configs/`](configs) | client and gateway configuration files: Claude Code, Claude Desktop, HTTP, a strict read-only policy |
| [`policy-tests/`](policy-tests) | sample calls with the verdict a policy must give each one (`mcp-gateway-guard policy test`) |
| `weather_server.py` | a tiny server with fake weather, no network needed |
| `file_server.py` | a server with file tools, to try path rules on |
| `sqlite_server.py` | a server that runs any SQL, to try SQL rules on; never point it at real data |

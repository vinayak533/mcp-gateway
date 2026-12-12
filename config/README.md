# config

The settings the gateway uses when you run it from this folder (a copy of the
source code) instead of an installed copy.

- `gateway.yaml`: which MCP servers the gateway starts. Here, the example
  servers in [`examples/`](../examples).
- `policies.yaml`: the firewall rules for those servers.

Your own project gets its own two files from `mcp-gateway-guard init`. Every
setting is described in [docs/configuration.md](../docs/configuration.md) and
[docs/policies.md](../docs/policies.md).

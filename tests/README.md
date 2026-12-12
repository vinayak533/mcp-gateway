# tests

Automated checks that run on every change. Run them all with `make check`
(Windows: `.\make.ps1 check`).

- `test_*.py`: one file per part of the gateway, named after it.
- `fuzz/`: random inputs thrown at the path and SQL rules.
- `servers/`: small, deliberately badly behaved MCP servers (slow, crashing,
  malicious) that the gateway must survive.

The attacks the firewall must block live in [`bypass-corpus/`](../bypass-corpus).
How the tests are counted and what each kind proves:
[docs/testing.md](../docs/testing.md).

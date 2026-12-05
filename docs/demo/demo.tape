# A 30-second demo of mcp-gateway-guard, for VHS (https://github.com/charmbracelet/vhs).
# Record it from the repository root after `make setup`:
#
#     make demo            (Windows: .\make.ps1 demo)
#
# It writes docs/demo/demo.gif. Every command below runs for real, against the
# example SQLite server (examples/sqlite_server.py) and a throwaway configuration
# made by docs/demo/setup.sh. tests/test_demo.py runs the same commands, in the
# same order, so this file cannot drift from what the gateway does.
# See docs/demo/README.md.

Output docs/demo/demo.gif

Set Shell bash
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 24
Set TypingSpeed 30ms

# Not recorded: .venv on PATH, a temporary gateway.yaml, policies.yaml and audit
# log, that gateway started on 127.0.0.1, and `agent`, a tiny MCP client
# standing in for Claude Code or Cursor.
Hide
Type "source docs/demo/setup.sh"
Enter
Wait+Screen@120s /ready/
Type "clear"
Enter
Sleep 500ms
Show

# 1. May an agent read .env? Ask the policy; nothing runs.
Type "mcp-gateway-guard policy explain filesystem.read_text_file path=.env"
Sleep 500ms
Enter
Wait+Screen@60s /DENY/
Sleep 3s

Hide
Type "clear"
Enter
Sleep 300ms
Show

# 2. The agent tries to drop a table: denied, and the denial names the rule.
Type `agent sqlite.run_query sql="DROP TABLE notes"`
Sleep 500ms
Enter
Wait+Screen@60s /Denied/
Sleep 3s

Hide
Type "clear"
Enter
Sleep 300ms
Show

# 3. A write needs a person's yes. The gateway asks; --approve answers yes.
Type `agent --approve sqlite.add_note title=standup body="Ship the demo"`
Sleep 500ms
Enter
Wait+Screen@60s /created_at/
Sleep 4s

Hide
Type "clear"
Enter
Sleep 300ms
Show

# 4. Every call above is in a hash-chained audit log. Check the chain.
Type "mcp-gateway-guard audit verify"
Sleep 500ms
Enter
Wait+Screen@60s /intact/
Sleep 4s

# Not recorded: stop the demo's gateway.
Hide
Type "demo_stop"
Enter
Wait+Screen@30s /stopped/

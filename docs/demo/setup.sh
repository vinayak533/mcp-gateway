# Throwaway setup for the demo. demo.tape sources it before recording; you can
# too, to run the demo's commands by hand. From the repository root, in bash,
# after `make setup` (or `make deps`):
#
#     source docs/demo/setup.sh
#
# What it does, and nothing else:
#   - puts the project's .venv first on PATH (mcp-gateway-guard, python);
#   - unsets every MCP_GATEWAY_* variable in this shell: an override such as
#     MCP_GATEWAY__AUDIT__PATH would otherwise reach the demo's gateway;
#   - makes a new temporary folder and writes the demo's gateway.yaml and
#     policies.yaml into it (scripts/demo.py setup); the audit log, the example
#     database and the gateway's log go there too;
#   - points the gateway at that folder with MCP_GATEWAY_CONFIG,
#     MCP_GATEWAY_POLICIES and MCP_GATEWAY_HOME, so your own configuration and
#     audit log are never read or written;
#   - starts that gateway in the background on 127.0.0.1 (scripts/demo.py start);
#   - defines `agent`, a tiny MCP client standing in for Claude Code, Cursor and
#     the like, and `demo_stop`, which stops the gateway (so does leaving the shell).
# The folder is left in place afterwards so you can look at it; it is printed.

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    echo "demo: source this file (source docs/demo/setup.sh); running it changes nothing" >&2
    exit 2
fi

if [ ! -f scripts/demo.py ]; then
    echo "demo: run this from the repository root" >&2
    return 1
fi
if [ -x .venv/bin/python ]; then
    PATH="$PWD/.venv/bin:$PATH"
elif [ -x .venv/Scripts/python.exe ]; then  # Git Bash on Windows
    PATH="$PWD/.venv/Scripts:$PATH"
else
    echo "demo: no .venv here; run 'make setup' (or .\\make.ps1 setup) first" >&2
    return 1
fi
export PATH

for demo_var in $(compgen -e); do
    case "$demo_var" in MCP_GATEWAY_*) unset "$demo_var" ;; esac
done
unset demo_var

DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mcp-gateway-demo.XXXXXX")" || return 1
python scripts/demo.py setup "$DEMO_DIR" >/dev/null || return 1
export MCP_GATEWAY_CONFIG="$DEMO_DIR/gateway.yaml"
export MCP_GATEWAY_POLICIES="$DEMO_DIR/policies.yaml"
export MCP_GATEWAY_HOME="$DEMO_DIR/home"

DEMO_ROOT="$PWD"
agent() { python "$DEMO_ROOT/scripts/demo.py" agent "$@"; }
demo_stop() { python "$DEMO_ROOT/scripts/demo.py" stop; }
trap demo_stop EXIT

python scripts/demo.py start || return 1
echo "demo: ready in $DEMO_DIR"

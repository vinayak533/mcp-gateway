#!/bin/sh
# mcp-gateway-guard installer for macOS and Linux.
#
#   curl -LsSf https://raw.githubusercontent.com/vinayak533/mcp-gateway/main/install.sh | sh
#   ./install.sh                      # from a clone: installs that checkout
#   ./install.sh --yes                # anything after the options goes to `mcp-gateway-guard init`
#
# What it does, in order:
#   1. installs uv (https://docs.astral.sh/uv/) if it is not on PATH; uv brings
#      its own Python 3.11+ if the system has none;
#   2. installs mcp-gateway-guard as a uv tool, in its own environment, with bytecode
#      compiled (a faster first start, which MCP clients wait on);
#   3. downloads the search model (about 200 MB; the gateway works without it,
#      with keyword search, until it is there);
#   4. runs `mcp-gateway-guard init` (imports the MCP servers your clients use, writes a
#      starter policy, and offers to route each client through the gateway:
#      every client file is backed up, `mcp-gateway-guard undo` restores them);
#   5. runs `mcp-gateway-guard doctor`.
#
# Settings (environment variables):
#   MCP_GATEWAY_GUARD_SOURCE    what to install: a package spec, a wheel, a folder or a
#                      git URL (default: this checkout when run from one,
#                      else `mcp-gateway-guard` from PyPI)
#   MCP_GATEWAY_GUARD_VERSION   a version from PyPI, e.g. 0.1.0 (default: the latest)
#   MCP_GATEWAY_GUARD_NO_MODEL=1        skip the model download
#   MCP_GATEWAY_GUARD_NO_INIT=1         skip `init` and `doctor`
#   MCP_GATEWAY_GUARD_NO_MODIFY_PATH=1  do not add uv's tool folder to your shell profile
set -eu

say() { printf '%s\n' "mcp-gateway-guard install: $*" >&2; }
fail() { say "error: $*"; exit 1; }
run() { say "+ $*"; "$@"; }

# Read the answers to `init` from the terminal even when this script arrived on stdin.
tty_stdin() {
    if [ -t 0 ]; then
        "$@"
    elif (: </dev/tty) 2>/dev/null; then
        "$@" </dev/tty
    else
        # Nobody to ask: write the files, but leave the client configs alone.
        say "no terminal to ask questions on: running init with --yes --no-rewrite"
        "$@" --yes --no-rewrite
    fi
}

# 1. uv
if ! command -v uv >/dev/null 2>&1; then
    for candidate in "$HOME/.local/bin" "$HOME/.cargo/bin"; do
        if [ -x "$candidate/uv" ]; then PATH="$candidate:$PATH"; fi
    done
fi
if ! command -v uv >/dev/null 2>&1; then
    say "uv is not installed; installing it from astral.sh"
    if command -v curl >/dev/null 2>&1; then
        curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH="${MCP_GATEWAY_GUARD_NO_MODIFY_PATH:-0}" sh
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH="${MCP_GATEWAY_GUARD_NO_MODIFY_PATH:-0}" sh
    else
        fail "neither curl nor wget is available to fetch uv; install uv yourself: https://docs.astral.sh/uv/"
    fi
    PATH="$HOME/.local/bin:$PATH"
    command -v uv >/dev/null 2>&1 || fail "uv was installed but is not on PATH; open a new terminal and run this again"
fi
say "using $(uv --version)"

# 2. mcp-gateway-guard
here=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)
if [ -n "${MCP_GATEWAY_GUARD_SOURCE:-}" ]; then
    source_spec=$MCP_GATEWAY_GUARD_SOURCE
elif [ -n "$here" ] && [ -f "$here/pyproject.toml" ] && grep -q '^name = "mcp-gateway-guard"' "$here/pyproject.toml"; then
    source_spec=$here
    say "installing this checkout: $here"
elif [ -n "${MCP_GATEWAY_GUARD_VERSION:-}" ]; then
    source_spec="mcp-gateway-guard==$MCP_GATEWAY_GUARD_VERSION"
else
    source_spec="mcp-gateway-guard"
fi
case $source_spec in
    /*|./*|../*|*.whl) [ -e "$source_spec" ] || fail "$source_spec does not exist" ;;
esac
if ! run uv tool install --force --compile-bytecode "$source_spec"; then
    case $source_spec in
        mcp-gateway-guard|mcp-gateway-guard==*)
            fail "could not install $source_spec from PyPI. From a clone, run ./install.sh in it, or set MCP_GATEWAY_GUARD_SOURCE to a wheel, folder or git URL" ;;
        *) fail "could not install $source_spec" ;;
    esac
fi

tool_bin=$(uv tool dir --bin)
case ":$PATH:" in
    *":$tool_bin:"*) ;;
    *)
        PATH="$tool_bin:$PATH"
        if [ "${MCP_GATEWAY_GUARD_NO_MODIFY_PATH:-0}" = 1 ]; then
            say "$tool_bin is not on your PATH (MCP_GATEWAY_GUARD_NO_MODIFY_PATH is set): add it yourself"
        else
            uv tool update-shell >/dev/null 2>&1 || say "add $tool_bin to your PATH to run mcp-gateway-guard"
            say "added $tool_bin to your shell profile; open a new terminal to use mcp-gateway-guard there"
        fi ;;
esac
guard=$tool_bin/mcp-gateway-guard
"$guard" --version >/dev/null || fail "mcp-gateway-guard was installed but does not start: run '$guard --version' to see why"
say "installed $("$guard" --version)"

# 3. the search model
if [ "${MCP_GATEWAY_GUARD_NO_MODEL:-0}" != 1 ]; then
    run "$guard" models download || say "the model download failed: search uses keywords until it works (run 'mcp-gateway-guard models download' later)"
fi

# 4 and 5. configuration
if [ "${MCP_GATEWAY_GUARD_NO_INIT:-0}" = 1 ]; then
    say "done. Next: mcp-gateway-guard init, then mcp-gateway-guard doctor"
    exit 0
fi
tty_stdin "$guard" init "$@" || fail "'mcp-gateway-guard init' failed (see above); run it again when fixed"
"$guard" doctor || say "doctor found problems (above); 'mcp-gateway-guard doctor' checks again"
say "done. Restart your MCP clients so they start the gateway. Undo the client changes with: mcp-gateway-guard undo"

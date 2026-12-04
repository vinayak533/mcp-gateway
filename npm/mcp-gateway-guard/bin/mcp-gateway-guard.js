#!/usr/bin/env node
// `npx -y mcp-gateway-guard`: start the mcp-gateway-guard Python package through uvx (or pipx).
//
// This package contains no gateway code. It runs
//   uvx --compile-bytecode --from mcp-gateway-guard==<this version> mcp-gateway-guard <args>
// or, without uv,
//   pipx run --spec mcp-gateway-guard==<this version> mcp-gateway-guard <args>
// with stdin/stdout/stderr passed straight through, so MCP clients that only
// know how to launch npm packages get the same gateway, byte for byte.
//
// MCP_GATEWAY_GUARD_SPEC overrides what is installed (a version range, a local wheel,
// a git URL), for testing.
"use strict";

const { spawn } = require("node:child_process");
const { version } = require("../package.json");

const spec = process.env.MCP_GATEWAY_GUARD_SPEC || `mcp-gateway-guard==${version}`;
const args = process.argv.slice(2);
const runners = [
  ["uvx", ["--compile-bytecode", "--from", spec, "mcp-gateway-guard", ...args]],
  ["pipx", ["run", "--spec", spec, "mcp-gateway-guard", ...args]],
];

function run(index) {
  if (index >= runners.length) {
    process.stderr.write(
      "mcp-gateway-guard: needs uv (https://docs.astral.sh/uv/) or pipx to run the Python package.\n" +
        "  Install uv, then run this again, or run `uvx mcp-gateway-guard` directly.\n",
    );
    process.exit(127);
  }
  const [command, commandArgs] = runners[index];
  const child = spawn(command, commandArgs, { stdio: "inherit", windowsHide: true });
  let started = false;
  child.on("spawn", () => {
    started = true;
  });
  child.on("error", (error) => {
    if (!started && error.code === "ENOENT") {
      run(index + 1); // not installed: try the next runner
      return;
    }
    process.stderr.write(`mcp-gateway-guard: could not run ${command}: ${error.message}\n`);
    process.exit(1);
  });
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(signal, () => {
      if (!child.killed) child.kill(signal);
    });
  }
  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
      return;
    }
    process.exit(code === null ? 1 : code);
  });
}

run(0);

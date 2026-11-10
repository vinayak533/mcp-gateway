#!/usr/bin/env node
// `npx -y veto-mcp`: start the veto-mcp Python package through uvx (or pipx).
//
// This package contains no gateway code. It runs
//   uvx --from veto-mcp==<this version> veto-mcp <args>
// or, without uv,
//   pipx run --spec veto-mcp==<this version> veto-mcp <args>
// with stdin/stdout/stderr passed straight through, so MCP clients that only
// know how to launch npm packages get the same gateway, byte for byte.
//
// VETO_MCP_SPEC overrides what is installed (a version range, a local wheel,
// a git URL), for testing.
"use strict";

const { spawn } = require("node:child_process");
const { version } = require("../package.json");

const spec = process.env.VETO_MCP_SPEC || `veto-mcp==${version}`;
const args = process.argv.slice(2);
const runners = [
  ["uvx", ["--from", spec, "veto-mcp", ...args]],
  ["pipx", ["run", "--spec", spec, "veto-mcp", ...args]],
];

function run(index) {
  if (index >= runners.length) {
    process.stderr.write(
      "veto-mcp: needs uv (https://docs.astral.sh/uv/) or pipx to run the Python package.\n" +
        "  Install uv, then run this again, or run `uvx veto-mcp` directly.\n",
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
    process.stderr.write(`veto-mcp: could not run ${command}: ${error.message}\n`);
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

"""The two steps of the policy-test action (``action.yml`` next to this file).

They are Python rather than shell so that they behave the same on Linux, macOS
and Windows runners::

    python policy_test.py install   # with setup-python's interpreter
    python policy_test.py run       # with the gateway's, which install reports

The action's inputs arrive as environment variables, never inside a script a
shell reads, and the files reach the gateway as separate arguments after
``--``: no file name, pattern or policy path can run anything.

``install`` puts the gateway at this action's own commit into a virtual
environment under ``RUNNER_TEMP``, with the exact, hashed dependency versions of
that commit's ``uv.lock`` (no extras). The job's own Python and PATH are left
alone. It writes ``python=<the environment's interpreter>`` to ``GITHUB_OUTPUT``.

``run`` reads:

``FILES``
    one path or glob pattern per line (``**`` matches folders). A pattern that
    matches no file fails the step, so a typo cannot pass with nothing tested.
``POLICIES``
    optional: test every file against this policy instead of the one it names.
``REPORT``
    optional: also write the output, annotations included, to this file.
"""

from __future__ import annotations

import glob
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

UV = "uv>=0.13.7,<0.14"
"""The uv the repository's own CI and Makefile use."""

REPO = Path(__file__).resolve().parents[2]
"""The repository at the action's commit (GitHub downloads all of it)."""

EXIT_CONFIG = 2


def scripts_dir(venv: Path) -> Path:
    return venv / ("Scripts" if os.name == "nt" else "bin")


def executable(venv: Path, name: str) -> Path:
    return scripts_dir(venv) / (f"{name}.exe" if os.name == "nt" else name)


def install(env: Mapping[str, str]) -> int:
    temp = Path(env["RUNNER_TEMP"])
    tools = temp / "mcp-gateway-guard-uv"
    venv = temp / "mcp-gateway-guard"
    subprocess.run([sys.executable, "-m", "venv", str(tools)], check=True)  # noqa: S603
    pip = [str(executable(tools, "python")), "-m", "pip", "install", "--quiet"]
    subprocess.run([*pip, "--disable-pip-version-check", UV], check=True)  # noqa: S603
    uv_env = {
        **env,
        "UV_PROJECT_ENVIRONMENT": str(venv),
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_CACHE_DIR": env.get("UV_CACHE_DIR") or str(temp / "mcp-gateway-guard-uv-cache"),
    }
    sync = [str(executable(tools, "uv")), "sync", "--locked", "--no-editable"]
    sync += ["--project", str(REPO), "--python", sys.executable]
    subprocess.run(sync, check=True, env=uv_env)  # noqa: S603
    python = executable(venv, "python")
    subprocess.run([str(python), "-m", "mcp_gateway", "--version"], check=True)  # noqa: S603
    with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as out:
        out.write(f"python={python}\n")
    return 0


def expand(patterns: str) -> tuple[list[str], list[str]]:
    """(files in the order given, without repeats; patterns that matched no file).

    A line naming an existing file is taken as it is, even if it holds glob
    characters (``tests[1].yaml``); any other line is a glob pattern.
    """
    files: list[str] = []
    seen: set[str] = set()
    unmatched: list[str] = []
    for line in patterns.splitlines():
        pattern = line.strip()
        if not pattern:
            continue
        if Path(pattern).is_file():
            found = [pattern]
        else:
            # glob.glob, not Path.glob: a pattern may be absolute.
            matches = sorted(glob.glob(pattern, recursive=True))  # noqa: PTH207
            found = [p for p in matches if Path(p).is_file()]
        if not found:
            unmatched.append(pattern)
        for name in found:
            key = os.path.normcase(os.path.normpath(name))  # t/a.yaml is t\a.yaml on Windows
            if key not in seen:
                seen.add(key)
                files.append(name)
    return files, unmatched


def run(env: Mapping[str, str]) -> int:
    from mcp_gateway.policy.testing import github_error  # noqa: PLC0415 - the gateway's env

    files, unmatched = expand(env.get("FILES", ""))
    notes = [
        github_error(None, f"no file matches {p!r}", title="policy test: nothing to test")
        for p in unmatched
    ]
    if not files and not unmatched:
        notes.append(
            github_error(None, "the files input is empty", title="policy test: nothing to test")
        )
    status = EXIT_CONFIG if notes else 0
    output = "".join(notes).encode("utf-8")
    if files:
        command = [sys.executable, "-m", "mcp_gateway", "policy", "test", "--format", "github"]
        if policies := env.get("POLICIES", "").strip():
            command += ["--policies", policies]
        done = subprocess.run([*command, "--", *files], stdout=subprocess.PIPE, check=False)  # noqa: S603
        output += done.stdout
        # A negative code is a signal (the gateway was killed): never a pass.
        status = max(status, done.returncode if done.returncode >= 0 else EXIT_CONFIG)
    sys.stdout.buffer.write(output)
    sys.stdout.flush()
    if report := env.get("REPORT", "").strip():
        Path(report).write_bytes(output)
    return status


def main(argv: list[str]) -> int:
    steps = {"install": install, "run": run}
    if len(argv) != 1 or argv[0] not in steps:
        sys.stderr.write("usage: policy_test.py install|run\n")
        return EXIT_CONFIG
    return steps[argv[0]](os.environ)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

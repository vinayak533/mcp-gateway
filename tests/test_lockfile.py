"""T18: what gets installed is exactly what was locked, hashed and audited.

``uv.lock`` is the source of truth. ``requirements.lock`` is its export in the
requirements format, which is what pip-audit scans and what the release smoke
test installs with ``--require-hashes`` (the Docker image installs uv.lock itself,
with ``uv sync --locked``). These tests fail
if the two drift apart, if a pin loses its hashes, or if the audit is unhooked.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from conftest import ROOT

REQUIREMENTS = ROOT / "requirements.lock"
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)")
EXPORT = [
    "export",
    "--locked",
    "--offline",
    "--extra",
    "dev",
    "--no-emit-project",
    "--format",
    "requirements-txt",
]


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_blocks(text: str) -> dict[str, list[str]]:
    """Each pinned requirement with the lines that belong to it (hashes, comments)."""
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        match = PIN.match(line)
        if match:
            current = blocks.setdefault(normalise(match.group(1)), [])
        elif current is not None and line.startswith(" "):
            current.append(line.strip())
        elif line.strip() and not line.startswith("#"):
            raise AssertionError(f"unpinned line in requirements.lock: {line!r}")
    return blocks


def test_every_locked_requirement_is_pinned_and_hashed() -> None:
    blocks = requirement_blocks(REQUIREMENTS.read_text(encoding="utf-8"))
    assert len(blocks) > 50
    unhashed = [
        name for name, lines in blocks.items() if not any("--hash=sha256:" in x for x in lines)
    ]
    assert unhashed == []


def test_every_declared_dependency_is_locked() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared = [*project["dependencies"], *project["optional-dependencies"]["dev"]]
    names = {normalise(re.split(r"[<>=!~;\[ ]", spec, maxsplit=1)[0]) for spec in declared}
    locked = requirement_blocks(REQUIREMENTS.read_text(encoding="utf-8"))
    assert names - set(locked) == set()


def test_requirements_lock_is_the_export_of_uv_lock() -> None:
    """`uv export --locked` also fails if uv.lock no longer matches pyproject.toml."""
    uv = Path(sys.executable).parent / ("uv.exe" if sys.platform == "win32" else "uv")
    if not uv.is_file():
        pytest.skip("uv is not installed in this environment (it is a dev dependency)")
    env = {
        **os.environ,
        "UV_CACHE_DIR": str(ROOT / ".cache" / "uv"),
        "UV_PYTHON_DOWNLOADS": "never",
    }
    proc = subprocess.run(  # noqa: S603 - our own pinned uv, fixed arguments
        [str(uv), *EXPORT],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    def pins(text: str) -> list[str]:
        return [line for line in text.splitlines() if not line.lstrip().startswith("#")]

    assert pins(proc.stdout) == pins(REQUIREMENTS.read_text(encoding="utf-8")), (
        "requirements.lock is out of date: run `make lock`"
    )


def test_the_audit_runs_in_ci_against_the_hashed_lockfile() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    recipe = makefile.split("audit-deps:", 1)[1].split("\n\n", 1)[0]
    assert "pip-audit" in recipe
    assert "--require-hashes" in recipe
    assert "requirements.lock" in recipe
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "make audit-deps" in ci


def _installs_deps(job: dict[str, Any]) -> bool:
    runs = [str(step.get("run", "")) for step in job.get("steps", [])]
    return any(re.search(r"\bmake(\.ps1)? deps\b", run) for run in runs)


def _setup_python_versions(job: dict[str, Any]) -> set[str]:
    return {
        str(step["with"]["python-version"])
        for step in job.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    }


@pytest.mark.parametrize(
    "workflow", sorted((ROOT / ".github" / "workflows").glob("*.yml")), ids=lambda p: p.name
)
def test_every_job_that_installs_deps_pins_uv_to_its_python(workflow: Path) -> None:
    # The Makefile forbids uv's own Python downloads, and .python-version names one
    # version; a job that installs another with setup-python but does not say so
    # in UV_PYTHON fails at `make deps` (helm.yml's kind install did).
    data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    for name, job in data.get("jobs", {}).items():
        if not _installs_deps(job):
            continue
        env = {**data.get("env", {}), **job.get("env", {})}
        assert "UV_PYTHON" in env, f"{workflow.name}: job {name} runs make deps without UV_PYTHON"
        assert _setup_python_versions(job) == {str(env["UV_PYTHON"])}, f"{workflow.name}: {name}"


UV_SYNC = re.compile(r"\buv\)?\s+sync\b", re.IGNORECASE)  # uv sync, $(UV) sync
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


@pytest.mark.parametrize(
    "path", [*WORKFLOWS, ROOT / "Makefile", ROOT / "Dockerfile"], ids=lambda p: p.name
)
def test_every_uv_sync_installs_the_lock_as_it_stands(path: Path) -> None:
    # A bare `uv sync` re-resolves uv.lock when it is out of step with pyproject.toml
    # or with the strategy it was resolved by. nightly.yml's lowest job ran
    # `uv lock --resolution lowest-direct` then `uv sync`, which put the newest
    # versions back, so the lower bounds were never tested.
    for line in path.read_text(encoding="utf-8").splitlines():
        if UV_SYNC.search(line) and not line.lstrip().startswith("#"):
            assert "--locked" in line or "--frozen" in line, f"{path.name}: {line.strip()}"


def test_every_deselected_test_exists() -> None:
    # pytest ignores a --deselect that matches nothing, so a renamed test would
    # quietly run again where a workflow meant to leave it out.
    for workflow in WORKFLOWS:
        text = workflow.read_text(encoding="utf-8")
        for file, name in re.findall(r"--deselect[= ](\S+?\.py)::(\w+)", text):
            source = (ROOT / file).read_text(encoding="utf-8")
            assert re.search(rf"^def {name}\(", source, re.MULTILINE), (
                f"{workflow.name} deselects {file}::{name}, which does not exist"
            )

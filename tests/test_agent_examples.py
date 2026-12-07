"""The agent framework examples under examples/agents/ (roadmap 3.4).

The frameworks themselves are not installed here (they stay out of the
gateway's dependencies), so these tests check what can be checked without
them: the gateway config the examples start loads and asks for approvals, every
dependency is pinned, no example carries a key, the clients wait longer than
the gateway's approval timeout, and each README links its framework's MCP docs.
Running the examples is in each README.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

import pytest

from mcp_gateway.config import load_gateway_config

ROOT = Path(__file__).resolve().parent.parent
AGENTS = ROOT / "examples" / "agents"
PYTHON = {
    "openai-agents": ("openai_agent.py", "openai-agents"),
    "llamaindex": ("llamaindex_agent.py", "llama-index-tools-mcp"),
    "crewai": ("crewai_agent.py", "crewai-tools[mcp]"),
}
DOCS = {
    "openai-agents": "https://github.com/openai/openai-agents-python/blob/main/docs/mcp.md",
    "llamaindex": "https://github.com/run-llama/llama_index/tree/main/llama-index-integrations/tools/llama-index-tools-mcp",
    "crewai": "https://docs.crewai.com/en/mcp/overview",
    "vercel-ai-sdk": "https://ai-sdk.dev/docs/ai-sdk-core/mcp-tools",
}
SOURCES = [AGENTS / d / f for d, (f, _) in PYTHON.items()] + [AGENTS / "vercel-ai-sdk" / "agent.ts"]


def test_the_examples_gateway_config_loads_and_asks_a_person() -> None:
    config = load_gateway_config(AGENTS / "gateway.yaml", {})
    assert [s.name for s in config.servers] == ["weather", "sqlite", "files"]
    assert all(Path(str(getattr(s, "cwd", ""))).resolve() == ROOT for s in config.servers)
    assert list(config.approval.methods) == ["elicitation", "web"]
    assert config.approval.timeout_seconds == 300


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.parent.name)
def test_each_example_starts_the_gateway_with_files_that_exist(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "examples/agents/gateway.yaml" in text
    assert "config/policies.yaml" in text
    assert (ROOT / "config" / "policies.yaml").is_file()


@pytest.mark.parametrize("name", ["openai-agents", "llamaindex"])
def test_the_client_waits_longer_than_the_approval_timeout(name: str) -> None:
    tree = ast.parse((AGENTS / name / PYTHON[name][0]).read_text(encoding="utf-8"))
    timeouts = [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "TIMEOUT" for t in node.targets)
        and isinstance(node.value, ast.Constant)
    ]
    assert timeouts
    assert isinstance(timeouts[0], int)
    assert timeouts[0] > 300


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.parent.name)
def test_no_example_carries_a_key(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"sk-[A-Za-z0-9_-]{16,}", text)
    # The model key and the gateway token come only from the environment.
    assert "OPENAI_API_KEY" in text
    assert "MCP_GATEWAY_TOKEN" in text
    assert not re.search(r"(api_key|apiKey|Bearer )\s*[=:]?\s*[\"'][A-Za-z0-9_-]{8,}", text)


@pytest.mark.parametrize("name", list(PYTHON))
def test_python_requirements_are_pinned_and_stay_out_of_pyproject(name: str) -> None:
    lines = [
        line
        for line in (AGENTS / name / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    assert lines
    assert all(re.fullmatch(r"[a-z0-9-]+(\[[a-z]+\])?==\d+(\.\d+)+", x) for x in lines)
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    listed = json.dumps(project["project"]).lower()
    assert PYTHON[name][1].split("[")[0] not in listed


def test_the_typescript_example_is_pinned_and_locked() -> None:
    folder = AGENTS / "vercel-ai-sdk"
    package = json.loads((folder / "package.json").read_text(encoding="utf-8"))
    pins = {**package["dependencies"], **package["devDependencies"]}
    assert {"ai", "@ai-sdk/mcp", "@ai-sdk/openai", "zod", "tsx", "typescript"} <= set(pins)
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in pins.values()), pins
    lock = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))
    assert lock["packages"][""]["dependencies"] == package["dependencies"]


def test_the_typescript_example_answers_approvals_in_band() -> None:
    text = (AGENTS / "vercel-ai-sdk" / "agent.ts").read_text(encoding="utf-8")
    assert "capabilities: { elicitation: {} }" in text
    assert "onElicitationRequest(ElicitationRequestSchema" in text
    # Only an explicit "y" approves; the gateway's field is "approve".
    assert "!== 'y') return { action: 'decline' }" in text
    assert "content: { approve: true }" in text


@pytest.mark.parametrize("name", list(DOCS))
def test_each_readme_links_the_framework_docs_and_both_transports(name: str) -> None:
    readme = (AGENTS / name / "README.md").read_text(encoding="utf-8")
    assert DOCS[name] in readme
    assert "--fake" in readme
    assert "--http" in readme
    assert "OPENAI_API_KEY" in readme


def test_docs_agents_lists_every_example() -> None:
    text = (ROOT / "docs" / "agents.md").read_text(encoding="utf-8")
    for name in DOCS:
        assert f"../examples/agents/{name}/" in text

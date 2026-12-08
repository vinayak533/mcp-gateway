"""The Helm chart (deploy/helm/mcp-gateway-guard) and its CI workflow, without Helm.

Helm itself runs in .github/workflows/helm.yml (lint, template + kubeconform,
refused values, a kind install). These tests pin what that cannot: the chart's
config is the image's, its defaults are safe and pass the chart's own schema,
and the workflow is pinned the way the others are.
"""

from __future__ import annotations

import importlib.util
import json
import re
import tomllib
from pathlib import Path
from types import ModuleType
from typing import Any

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "mcp-gateway-guard"
WORKFLOW = ROOT / ".github" / "workflows" / "helm.yml"


def load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def values() -> dict[str, Any]:
    data = load(CHART / "values.yaml")
    assert isinstance(data, dict)
    return data


def schema() -> dict[str, Any]:
    data = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_the_chart_ships_the_images_config() -> None:
    for name in ("gateway.yaml", "policies.yaml"):
        assert (CHART / "files" / name).read_bytes() == (ROOT / "config" / name).read_bytes()


def test_the_image_bakes_the_model_its_config_names() -> None:
    # The image has no network at runtime: a search.model it did not bake in
    # leaves search on keywords only, with nothing failing.
    from mcp_gateway.config import DEFAULT_MODEL  # noqa: PLC0415

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    baked = re.findall(r"^ARG EMBED_MODEL=(\S+)$", dockerfile, re.MULTILINE)
    assert baked == [DEFAULT_MODEL]
    assert "FastEmbedEmbedder(os.environ['EMBED_MODEL']" in dockerfile
    assert load(ROOT / "config" / "gateway.yaml")["search"]["model"] == DEFAULT_MODEL


def test_versions_match_the_release() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    chart = load(CHART / "Chart.yaml")
    assert chart["apiVersion"] == "v2"
    assert chart["appVersion"] == project["version"] == values()["image"]["tag"]


def test_the_image_is_the_one_release_publishes() -> None:
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "ghcr.io/${{ github.repository_owner }}/mcp-gateway-guard" in release
    assert "type=semver,pattern={{version}}" in release
    image = values()["image"]
    assert image["repository"] == "ghcr.io/vinayak533/mcp-gateway-guard"
    assert re.fullmatch(r"\d+\.\d+\.\d+", image["tag"])  # a {{version}} tag, never latest


def test_defaults_hold_no_token_and_pass_the_schema() -> None:
    data = values()
    assert data["auth"] == {"existingSecret": "", "existingSecretKey": "token", "token": ""}
    jsonschema.validate(data, schema())


def test_defaults_lock_the_container_down() -> None:
    data = values()
    assert data["podSecurityContext"]["runAsNonRoot"] is True
    assert data["podSecurityContext"]["runAsUser"] == 10001  # the Dockerfile's user
    assert data["podSecurityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    container = data["securityContext"]
    assert container["readOnlyRootFilesystem"] is True
    assert container["allowPrivilegeEscalation"] is False
    assert container["capabilities"] == {"drop": ["ALL"]}
    assert data["resources"]["limits"]["memory"]
    assert data["persistence"]["enabled"] is True


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("securityContext", "readOnlyRootFilesystem"), False),
        (("securityContext", "allowPrivilegeEscalation"), True),
        (("securityContext", "privileged"), True),
        (("securityContext", "capabilities", "add"), ["NET_ADMIN"]),
        (("securityContext", "capabilities", "drop"), []),
        (("podSecurityContext", "runAsNonRoot"), False),
        (("image", "tag"), "latest"),
        (("image", "digest"), "latest"),
        (("service", "port"), 0),
        (("surprise",), True),
    ],
)
def test_the_schema_refuses_unsafe_values(path: tuple[str, ...], value: object) -> None:
    data = values()
    node = data
    for key in path[:-1]:
        node = node.setdefault(key, {})
    node[path[-1]] = value
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(data, schema())


def test_the_deployment_template_keeps_the_promises() -> None:
    text = (CHART / "templates" / "deployment.yaml").read_text(encoding="utf-8")
    assert "automountServiceAccountToken: false" in text
    assert "replicas: 1" in text
    assert "type: Recreate" in text
    for probe, path in (("startupProbe", "/livez"), ("livenessProbe", "/livez")):
        assert re.search(rf"{probe}:\s+httpGet:\s+path: {path}", text)
    assert re.search(r"readinessProbe:\s+httpGet:\s+path: /readyz", text)
    assert "MCP_GATEWAY__SERVE__AUTH_TOKEN" in text
    assert "secretKeyRef" in text
    for mount in ("/app/logs", "/app/.cache", "/home/gateway", "/tmp"):  # noqa: S108
        assert f"mountPath: {mount}" in text


def test_the_token_is_required_and_never_both() -> None:
    helpers = (CHART / "templates" / "_helpers.tpl").read_text(encoding="utf-8")
    assert 'fail "the gateway needs a bearer token' in helpers
    assert 'fail "set auth.existingSecret or auth.token, not both"' in helpers


def test_the_workflow_is_pinned_and_covers_the_chart() -> None:
    workflow = load(WORKFLOW)
    steps = [s for job in workflow["jobs"].values() for s in job["steps"]]
    for step in steps:
        if "uses" in step:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
    env = workflow["env"]
    assert re.fullmatch(r"v\d+\.\d+\.\d+", env["HELM_VERSION"])
    assert re.fullmatch(r"[0-9a-f]{64}", env["KUBECONFORM_SHA256"])
    text = WORKFLOW.read_text(encoding="utf-8")
    for needed in ("helm lint", "kubeconform -strict", "helm install", "--wait", "search_smoke.py"):
        assert needed in text
    assert workflow["permissions"] == {"contents": "read"}


# --------------------------------------------------------------------------- #
# scripts/search_smoke.py
# --------------------------------------------------------------------------- #
def smoke() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "search_smoke", ROOT / "scripts" / "search_smoke.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("structured", "why"),
    [
        (None, "no structured result"),
        ({"tools": [], "message": "nothing"}, "found no tools"),
        ({"tools": [{"name": "files.read_file"}]}, "no tool named weather.*"),
        ({"tools": [{"name": "weather.get_weather"}]}, None),
    ],
)
def test_smoke_check(structured: dict[str, Any] | None, why: str | None) -> None:
    found = smoke().problem(structured, "weather.")
    assert (found is None) if why is None else (why in str(found))


def test_smoke_needs_a_token_from_the_environment(capsys: pytest.CaptureFixture[str]) -> None:
    module = smoke()
    assert module.main(["http://127.0.0.1:9/mcp"], env={}) == 2
    assert "MCP_GATEWAY_TOKEN" in capsys.readouterr().err
    assert module.main([], env={"MCP_GATEWAY_TOKEN": "t"}) == 2


def test_smoke_reports_an_unreachable_gateway(capsys: pytest.CaptureFixture[str]) -> None:
    module = smoke()
    assert module.main(["http://127.0.0.1:9/mcp"], env={"MCP_GATEWAY_TOKEN": "t"}) == 1
    assert "the call failed" in capsys.readouterr().err

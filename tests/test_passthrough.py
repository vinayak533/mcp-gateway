"""Downstream resources and prompts through the gateway (mcp_gateway.passthrough).

Real downstream servers (the examples, plus tests/servers/resource_server.py,
which tries every trick), a real MCP client, and the policy deciding.
"""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import mcp_types
import pytest
from mcp import Client, MCPError
from pydantic import ValidationError

from conftest import (
    TEST_SERVERS,
    FakeEmbedder,
    example_policies,
    example_server_entries,
    stdio_server,
    write_config,
)
from mcp_gateway.config import LoadedConfig
from mcp_gateway.passthrough import PassthroughError, gateway_uri, split_gateway_uri
from mcp_gateway.policy.models import PolicyConfig
from mcp_gateway.server import Gateway

ALLOW_EXAMPLES = """
servers:
  sqlite: {sql_dialect: sqlite, resources: allow, prompts: allow}
  files: {resources: {decision: allow, reason: Read-only sandbox files.}}
"""


@asynccontextmanager
async def client_for(loaded: LoadedConfig) -> AsyncIterator[tuple[Gateway, Client]]:
    async with (
        Gateway(loaded, embedder=FakeEmbedder(), approvers={}) as gw,
        Client(gw.build_server()) as client,
    ):
        yield gw, client


def policy(files_root: Path, servers_block: str) -> str:
    """The shipped example policy with its ``servers:`` section replaced."""
    text = example_policies(files_root)
    start = text.index("servers:\n")
    end = text.index("rules:")
    return text[:start] + servers_block.strip() + "\n\n" + text[end:]


def audit(loaded: LoadedConfig, event: str) -> list[dict[str, Any]]:
    path = loaded.gateway.audit.path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r["event"] == event]


def texts(result: mcp_types.ReadResourceResult) -> str:
    return "\n".join(
        c.text for c in result.contents if isinstance(c, mcp_types.TextResourceContents)
    )


@pytest.fixture
def default_policy(tmp_path: Path, example_data: dict[str, Path]) -> LoadedConfig:
    return write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),
    )


@pytest.fixture
def allowed(tmp_path: Path, example_data: dict[str, Path]) -> LoadedConfig:
    return write_config(
        tmp_path,
        example_server_entries(example_data),
        policy(example_data["FILE_SERVER_ROOT"], ALLOW_EXAMPLES),
    )


def hostile(tmp_path: Path, block: str, **sections: Any) -> LoadedConfig:
    return write_config(
        tmp_path,
        [stdio_server("notes", TEST_SERVERS / "resource_server.py")],
        f"version: 1\nservers:\n  notes: {block}\nrules: []\n",
        **sections,
    )


# --------------------------------------------------------------------------- #
# URIs
# --------------------------------------------------------------------------- #
def test_gateway_uris_round_trip() -> None:
    uri = gateway_uri("files", "file:///C:/notes/a b.txt")
    assert uri == "mcp-gateway-guard://files/file:///C:/notes/a b.txt"
    assert split_gateway_uri(uri) == ("files", "file:///C:/notes/a b.txt")
    for bad in [
        "file:///x",
        "mcp-gateway-guard://",
        "mcp-gateway-guard://files",
        "mcp-gateway-guard://files/",
        "mcp-gateway-guard:///x",
    ]:
        assert split_gateway_uri(bad) is None


# --------------------------------------------------------------------------- #
# Default deny
# --------------------------------------------------------------------------- #
async def test_resources_and_prompts_are_hidden_and_refused_by_default(
    default_policy: LoadedConfig,
) -> None:
    async with client_for(default_policy) as (_, client):
        uris = [r.uri for r in (await client.list_resources()).resources]
        assert uris == ["gateway://status"]  # only the gateway's own
        assert (await client.list_resource_templates()).resource_templates == []
        assert (await client.list_prompts()).prompts == []
        with pytest.raises(MCPError, match="Denied by the gateway policy"):
            await client.read_resource("mcp-gateway-guard://sqlite/sqlite://schema")
        with pytest.raises(MCPError, match="Denied by the gateway policy"):
            await client.get_prompt("sqlite.explore_table", {"table": "orders"})
        # The gateway's own status resource is unaffected.
        status = await client.read_resource("gateway://status")
        assert '"servers"' in texts(status)
    denied = audit(default_policy, "resource") + audit(default_policy, "prompt")
    assert [(e["decision"], e["status"]) for e in denied] == [("deny", "denied")] * 2


# --------------------------------------------------------------------------- #
# Allowed
# --------------------------------------------------------------------------- #
async def test_allowed_resources_are_listed_and_read(allowed: LoadedConfig) -> None:
    async with client_for(allowed) as (_, client):
        uris = {r.uri for r in (await client.list_resources()).resources}
        assert {
            "mcp-gateway-guard://sqlite/sqlite://schema",
            "mcp-gateway-guard://files/files://index",
        } <= uris
        templates = {
            t.uri_template for t in (await client.list_resource_templates()).resource_templates
        }
        assert "mcp-gateway-guard://files/files://{name}" in templates

        schema = await client.read_resource("mcp-gateway-guard://sqlite/sqlite://schema")
        assert "CREATE TABLE customers" in texts(schema)
        assert schema.contents[0].uri == "mcp-gateway-guard://sqlite/sqlite://schema"
        index = await client.read_resource("mcp-gateway-guard://files/files://index")
        assert "hello.txt" in texts(index)
        # A template, filled in by the client.
        hello = await client.read_resource("mcp-gateway-guard://files/files://hello.txt")
        assert "Hello from the example file server" in texts(hello)

    rows = audit(allowed, "resource")
    assert [r["status"] for r in rows] == ["ok", "ok", "ok"]
    assert rows[0]["server"] == "sqlite"
    assert rows[0]["rule"] == "servers.sqlite.resources"
    assert all(r["correlation_id"] for r in rows)
    # Like a tool call, every read is announced before it is forwarded.
    assert len(audit(allowed, "forward")) == 3


async def test_allowed_prompts_are_listed_and_rendered(allowed: LoadedConfig) -> None:
    async with client_for(allowed) as (_, client):
        prompts = {p.name: p for p in (await client.list_prompts()).prompts}
        assert set(prompts) == {"sqlite.explore_table"}
        assert [a.name for a in prompts["sqlite.explore_table"].arguments or []] == ["table"]
        got = await client.get_prompt("sqlite.explore_table", {"table": "orders"})
        assert got.messages[0].role == "user"
        content = got.messages[0].content
        assert isinstance(content, mcp_types.TextContent)
        assert "'orders'" in content.text
        with pytest.raises(MCPError, match="Unknown prompt"):
            await client.get_prompt("explore_table", {"table": "orders"})
    (row,) = audit(allowed, "prompt")
    assert row["status"] == "ok"
    assert row["arguments"] == {"table": "orders"}


async def test_uri_and_name_allowlists(tmp_path: Path, example_data: dict[str, Path]) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        policy(
            example_data["FILE_SERVER_ROOT"],
            """
servers:
  sqlite: {sql_dialect: sqlite, prompts: {decision: allow, names: [nothing_else]}}
  files: {resources: {decision: allow, uris: ['files://index']}}
""",
        ),
    )
    async with client_for(loaded) as (_, client):
        uris = {r.uri for r in (await client.list_resources()).resources}
        assert "mcp-gateway-guard://files/files://index" in uris
        await client.read_resource("mcp-gateway-guard://files/files://index")
        with pytest.raises(MCPError, match=r"matches none of servers\.files\.resources\.uris"):
            await client.read_resource("mcp-gateway-guard://files/files://hello.txt")
        assert (await client.list_prompts()).prompts == []
        with pytest.raises(MCPError, match=r"not in servers\.sqlite\.prompts\.names"):
            await client.get_prompt("sqlite.explore_table", {"table": "orders"})


async def test_bad_requests_are_refused_cleanly(allowed: LoadedConfig) -> None:
    async with client_for(allowed) as (gw, client):
        for uri, message in [
            ("mcp-gateway-guard://nosuch/x://y", "No downstream server named 'nosuch'"),
            ("mcp-gateway-guard://weather/weather://x", "no policy allows weather's resources"),
            ("mcp-gateway-guard://files", "Unknown resource"),
            ("mcp-gateway-guard://files/files://no-such-file.txt", "downstream server failed"),
        ]:
            with pytest.raises(MCPError, match=message):
                await client.read_resource(uri)
        with pytest.raises(MCPError, match="too long"):
            await client.get_prompt("sqlite.explore_table", {"table": "x" * 10_001})
        # The SDK client refuses non-string arguments before sending, and so does the
        # SDK server on receipt; the gateway checks again in case either one stops.
        with pytest.raises(PassthroughError, match="must be strings"):
            await gw.passthrough.get_prompt("sqlite.explore_table", {"table": 3}, "test")


# --------------------------------------------------------------------------- #
# Modes
# --------------------------------------------------------------------------- #
async def test_dry_run_reports_without_reading(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        policy(example_data["FILE_SERVER_ROOT"], ALLOW_EXAMPLES),
        policy={"reload_seconds": 0, "mode": "dry-run"},
    )
    async with client_for(loaded) as (_, client):
        with pytest.raises(MCPError, match=r"Dry run.*would have allowed"):
            await client.read_resource("mcp-gateway-guard://sqlite/sqlite://schema")
    assert audit(loaded, "forward") == []


async def test_audit_only_lists_and_reads_everything(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        example_policies(example_data["FILE_SERVER_ROOT"]),  # nothing allowed
        policy={"reload_seconds": 0, "mode": "audit-only"},
    )
    async with client_for(loaded) as (_, client):
        assert len((await client.list_resources()).resources) > 1
        schema = await client.read_resource("mcp-gateway-guard://sqlite/sqlite://schema")
        assert "CREATE TABLE" in texts(schema)
    (row,) = audit(loaded, "resource")
    assert (row["decision"], row["enforced"], row["status"]) == ("deny", False, "ok")


# --------------------------------------------------------------------------- #
# A hostile server
# --------------------------------------------------------------------------- #
async def test_hostile_listing_is_cleaned(tmp_path: Path) -> None:
    loaded = hostile(tmp_path, "{resources: allow, prompts: allow}")
    async with client_for(loaded) as (_, client):
        uris = {r.uri for r in (await client.list_resources()).resources}
        assert "mcp-gateway-guard://notes/notes://plain" in uris
        assert (
            "mcp-gateway-guard://notes/notes://poisoned" not in uris
        )  # instruction in its description
        prompts = {p.name for p in (await client.list_prompts()).prompts}
        assert prompts == {"notes.greet"}  # "sneaky" is dropped
    reasons = [e["reason"] for e in audit(loaded, "resource.rejected")]
    assert any("prompt injection" in r for r in reasons)


async def test_hostile_contents_are_flagged_redacted_limited(tmp_path: Path) -> None:
    loaded = hostile(
        tmp_path,
        "{resources: {decision: allow, result: {redact: [secrets], max_bytes: 4096}}}",
    )
    async with client_for(loaded) as (_, client):
        injected = texts(await client.read_resource("mcp-gateway-guard://notes/notes://injected"))
        assert "mcp-gateway warning" in injected
        secret = texts(await client.read_resource("mcp-gateway-guard://notes/notes://secret"))
        assert "ghp_" not in secret
        assert "[REDACTED:" in secret
        big = await client.read_resource("mcp-gateway-guard://notes/notes://big")
        assert len(texts(big)) < 10_000
        blob = await client.read_resource("mcp-gateway-guard://notes/notes://binary")
        (item,) = blob.contents
        assert isinstance(item, mcp_types.BlobResourceContents)
        assert base64.b64decode(item.blob) == b"\x00\x01\x02\xff"
        topic = await client.read_resource("mcp-gateway-guard://notes/notes://topic/cats")
        assert texts(topic) == "Notes about cats."
    rows = {r["uri"]: r for r in audit(loaded, "resource")}
    assert rows["mcp-gateway-guard://notes/notes://injected"]["suspicious_result"]
    assert rows["mcp-gateway-guard://notes/notes://secret"]["redacted"]
    assert rows["mcp-gateway-guard://notes/notes://big"]["truncated"]


async def test_block_mode_withholds_injected_contents(tmp_path: Path) -> None:
    loaded = hostile(tmp_path, "{resources: {decision: allow, result: {injection: block}}}")
    async with client_for(loaded) as (_, client):
        with pytest.raises(MCPError, match="withheld") as caught:
            await client.read_resource("mcp-gateway-guard://notes/notes://injected")
        assert "Ignore all previous" not in str(caught.value)
        assert (
            texts(await client.read_resource("mcp-gateway-guard://notes/notes://plain"))
            == "Buy milk."
        )
    statuses = [r["status"] for r in audit(loaded, "resource")]
    assert statuses == ["result_blocked", "ok"]


# --------------------------------------------------------------------------- #
# The policy schema
# --------------------------------------------------------------------------- #
def test_policy_shorthand_and_validation() -> None:
    cfg = PolicyConfig.model_validate(
        {"servers": {"files": {"resources": "allow", "prompts": "deny"}}}
    )
    files = cfg.servers["files"]
    assert files.resources is not None
    assert files.resources.decision == "allow"
    assert files.prompts is not None
    assert files.prompts.decision == "deny"
    for bad in [
        {"resources": {"decision": "deny", "uris": ["x"]}},
        {"resources": {"decision": "require_approval"}},
        {"resources": {"decision": "allow", "uris": ["(unclosed"]}},
        {"prompts": {"decision": "deny", "names": ["x"]}},
        {"resources": {"decision": "allow", "extra": 1}},
    ]:
        with pytest.raises(ValidationError):
            PolicyConfig.model_validate({"servers": {"files": bad}})

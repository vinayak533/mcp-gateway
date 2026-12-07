"""Identity end to end over HTTP: OIDC users, their verdicts, labels and audit entries.

The identity provider is a loopback HTTP app serving a JWKS of keys generated
here; the gateway is served by uvicorn on another loopback port. No network.
"""

from __future__ import annotations

import json
import socket
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import anyio
import httpx2
import jwt
import mcp_types
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.types import Receive, Scope, Send

from conftest import FakeEmbedder, example_server_entries, write_config
from mcp_gateway.approval import ApprovalRequest, CallbackApprover
from mcp_gateway.config import LoadedConfig
from mcp_gateway.server import Gateway, http_app

ISSUER = "https://login.example.com/"
AUDIENCE = "mcp-gateway"

POLICY = """
labels:
  secret:
    sources:
      - tool: files.read_file
        paths: {argument: path, names: [".env"]}
rules:
  - tool: weather.get_weather
    principals: {groups: [forecasters]}
    decision: allow
  - tool: weather.get_weather
    principals: {groups: [interns]}
    decision: require_approval
  - tool: weather.get_forecast
    decision: allow
    rate_limit: {max_calls: 2, per_seconds: 60, scope: session}
  - tool: files.read_file
    decision: allow
    paths:
      - {argument: path, allowed_dirs: [FILES]}
  - tool: sqlite.add_note
    decision: allow
    blocked_after: [secret]
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


@dataclass
class Idp:
    """A loopback identity provider: one RSA key, a JWKS endpoint, signed tokens."""

    key: rsa.RSAPrivateKey
    jwks_url: str = ""
    fetches: int = 0

    @property
    def jwk(self) -> dict[str, Any]:
        jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        jwk.update({"kid": "k1", "alg": "RS256", "use": "sig"})
        return jwk

    def token(self, user: str, groups: list[str], **overrides: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": user,
            "groups": groups,
            "iat": now,
            "exp": now + 300,
            **overrides,
        }
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "k1"})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        assert scope["type"] == "http"
        self.fetches += 1
        body = json.dumps({"keys": [self.jwk]}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})


@asynccontextmanager
async def uvicorn_serving(
    app: Any, port: int, lifespan: Literal["auto", "on", "off"] = "auto"
) -> AsyncIterator[None]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, lifespan=lifespan)
    server = uvicorn.Server(config)
    async with anyio.create_task_group() as tg:
        tg.start_soon(server.serve)
        with anyio.fail_after(10):
            while not server.started:  # noqa: ASYNC110
                await anyio.sleep(0.05)
        try:
            yield
        finally:
            server.should_exit = True


@dataclass
class Served:
    url: str
    loaded: LoadedConfig
    idp: Idp
    approver: CallbackApprover
    gateway: Gateway

    def audit(self, event: str | None = None) -> list[dict[str, Any]]:
        path = self.loaded.gateway.audit.path
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        return [r for r in rows if event is None or r["event"] == event]


@pytest.fixture(scope="module")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


@asynccontextmanager
async def served(
    tmp_path: Path,
    data: dict[str, Path],
    key: rsa.RSAPrivateKey,
    *,
    authenticated: bool = True,
    **sections: Any,
) -> AsyncIterator[Served]:
    idp = Idp(key)
    idp_port, port = free_port(), free_port()
    idp.jwks_url = f"http://127.0.0.1:{idp_port}/jwks.json"
    files = data["FILE_SERVER_ROOT"]
    files.mkdir(parents=True, exist_ok=True)
    (files / ".env").write_text("API_KEY=not-a-real-key\n", encoding="utf-8")
    (files / "notes.txt").write_text("hello\n", encoding="utf-8")
    oidc = {"issuer": ISSUER, "audience": AUDIENCE, "jwks_url": idp.jwks_url}
    loaded = write_config(
        tmp_path,
        example_server_entries(data),
        POLICY.replace("FILES", files.as_posix()),
        serve={"transport": "streamable_http", "port": port, "auth": {"oidc": oidc}},
        approval={"methods": ["terminal"], "timeout_seconds": 5},
        **sections,
    )
    approver = CallbackApprover(lambda req: False, name="terminal")
    async with (
        Gateway(loaded, embedder=FakeEmbedder(), approvers={"terminal": approver}) as gw,
        uvicorn_serving(idp, idp_port, lifespan="off"),
    ):
        server = gw.build_server()
        if authenticated:
            app = http_app(server, loaded.gateway.serve, gw)
        else:  # a wiring bug: the MCP app without the authentication middleware
            app = server.streamable_http_app(host="127.0.0.1")
        async with uvicorn_serving(app, port):
            yield Served(f"http://127.0.0.1:{port}/mcp", loaded, idp, approver, gw)


@asynccontextmanager
async def as_user(url: str, token: str) -> AsyncIterator[Client]:
    headers = {"Authorization": f"Bearer {token}"}
    async with (
        httpx2.AsyncClient(headers=headers) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        yield client


async def call(
    client: Client, tool: str, arguments: dict[str, Any] | None = None
) -> mcp_types.CallToolResult:
    return await client.call_tool("call_tool", {"tool": tool, "arguments": arguments or {}})


def text(result: mcp_types.CallToolResult) -> str:
    return "\n".join(b.text for b in result.content if isinstance(b, mcp_types.TextContent))


async def found(client: Client, query: str) -> list[str]:
    result = await client.call_tool("search_tools", {"query": query, "limit": 10})
    assert result.structured_content is not None
    return [t["name"] for t in result.structured_content["tools"]]


# --------------------------------------------------------------------------- #
# Done when: two users, different groups, different verdicts, both in the audit log
# --------------------------------------------------------------------------- #
async def test_two_users_get_different_verdicts_and_both_are_audited_by_name(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    async with served(tmp_path, example_data, signing_key) as s:
        weather = {"city": "Paris"}
        alice = s.idp.token("alice@example.com", ["forecasters"])
        bob = s.idp.token("bob@example.com", ["interns"])
        carol = s.idp.token("carol@example.com", [])
        async with as_user(s.url, alice) as client:
            allowed = await call(client, "weather.get_weather", weather)
            assert not allowed.is_error, text(allowed)
            assert "weather.get_weather" in await found(client, "weather in a city")
        async with as_user(s.url, bob) as client:
            asked = await call(client, "weather.get_weather", weather)
            assert asked.is_error
            assert "approval" in text(asked)
        async with as_user(s.url, carol) as client:
            denied = await call(client, "weather.get_weather", weather)
            assert denied.is_error
            assert "carol@example.com" in text(denied)
            assert "weather.get_weather" not in await found(client, "weather in a city")
        assert s.idp.fetches == 1  # one key fetch served every request

    calls = {e["principal"]: e for e in s.audit("call") if e["tool"] == "weather.get_weather"}
    assert calls["alice@example.com"]["decision"] == "allow"
    assert calls["alice@example.com"]["groups"] == ["forecasters"]
    assert calls["alice@example.com"]["rule_principals"] == {"groups": ["forecasters"]}
    assert calls["bob@example.com"]["decision"] == "require_approval"
    assert calls["bob@example.com"]["status"] == "approval_rejected"
    assert calls["carol@example.com"]["decision"] == "deny"
    assert calls["carol@example.com"]["check"] == "principals"
    assert "groups" not in calls["carol@example.com"]
    # Every entry written while handling a request names who sent it.
    handled = [e for e in s.audit() if "correlation_id" in e]
    assert handled
    assert all("principal" in e for e in handled), [e["event"] for e in handled]
    searches = {e["principal"] for e in s.audit("search")}
    assert {"alice@example.com", "carol@example.com"} <= searches


async def test_the_approval_prompt_names_the_user(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    async with served(tmp_path, example_data, signing_key) as s:
        bob = s.idp.token("bob@example.com", ["interns"])
        async with as_user(s.url, bob) as client:
            await call(client, "weather.get_weather", {"city": "Oslo"})
    [req] = s.approver.requests
    assert isinstance(req, ApprovalRequest)
    assert req.requester == "bob@example.com"
    assert "bob@example.com wants to run weather.get_weather" in req.message()
    approvals = [e for e in s.audit() if e["event"].startswith("approval")]
    assert all(e["principal"] == "bob@example.com" for e in approvals)


# --------------------------------------------------------------------------- #
# Labels and rate limits belong to each user
# --------------------------------------------------------------------------- #
async def test_one_users_secret_read_does_not_block_another_user(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    async with served(tmp_path, example_data, signing_key) as s:
        alice = s.idp.token("alice@example.com", ["forecasters"])
        bob = s.idp.token("bob@example.com", ["interns"])
        note = {"title": "t", "body": "b"}
        async with as_user(s.url, alice) as client:
            read = await call(client, "files.read_file", {"path": ".env"})
            assert not read.is_error, text(read)
            blocked = await call(client, "sqlite.add_note", note)
            assert blocked.is_error
            assert ".env" in text(blocked)
        async with as_user(s.url, bob) as client:
            posted = await call(client, "sqlite.add_note", note)
            assert not posted.is_error, text(posted)
        async with as_user(s.url, alice) as client:  # a new session: alice still holds it
            again = await call(client, "sqlite.add_note", note)
            assert again.is_error
    notes = {e["principal"]: e for e in s.audit("call") if e["tool"] == "sqlite.add_note"}
    assert notes["alice@example.com"]["check"] == "labels.secret"
    assert notes["bob@example.com"]["decision"] == "allow"


async def test_each_user_has_their_own_session_rate_limit(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    async with served(tmp_path, example_data, signing_key) as s:
        forecast = {"city": "Rome"}
        alice = s.idp.token("alice@example.com", [])
        bob = s.idp.token("bob@example.com", [])
        async with as_user(s.url, alice) as client:
            results = [await call(client, "weather.get_forecast", forecast) for _ in range(3)]
            assert [r.is_error for r in results] == [False, False, True]
        async with as_user(s.url, bob) as client:
            assert not (await call(client, "weather.get_forecast", forecast)).is_error


# --------------------------------------------------------------------------- #
# Fail closed
# --------------------------------------------------------------------------- #
async def test_bad_tokens_get_401_and_reach_nothing(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    other = rsa.generate_private_key(65537, 2048)
    async with served(tmp_path, example_data, signing_key) as s:
        now = int(time.time())
        forged = jwt.encode(
            {"iss": ISSUER, "aud": AUDIENCE, "sub": "mallory", "iat": now, "exp": now + 60},
            other,
            algorithm="RS256",
            headers={"kid": "k1"},
        )
        bad = {
            "none": None,
            "expired": s.idp.token("alice@example.com", [], exp=now - 3600),
            "other issuer": s.idp.token("alice@example.com", [], iss="https://evil.example/"),
            "other audience": s.idp.token("alice@example.com", [], aud="another-app"),
            "forged": forged,
        }
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        async with httpx2.AsyncClient() as http:
            for name, token in bad.items():
                headers = {} if token is None else {"Authorization": f"Bearer {token}"}
                response = await http.post(s.url, json=body, headers=headers)
                assert response.status_code == 401, name
                assert response.headers["www-authenticate"].startswith("Bearer"), name
                assert response.json()["error"] == "unauthorized", name
    assert not [e for e in s.audit() if "principal" in e]


async def test_metrics_need_a_valid_token_too(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    telemetry = {"prometheus": {"enabled": True}}
    async with served(tmp_path, example_data, signing_key, telemetry=telemetry) as s:
        metrics = s.url.replace("/mcp", "/metrics")
        alice = s.idp.token("alice@example.com", [])
        async with httpx2.AsyncClient() as http:
            assert (await http.get(metrics)).status_code == 401
            bad = {"Authorization": "Bearer a.b.c"}
            assert (await http.get(metrics, headers=bad)).status_code == 401
            good = {"Authorization": f"Bearer {alice}"}
            assert (await http.get(metrics, headers=good)).status_code == 200


async def test_a_request_no_middleware_authenticated_is_refused(
    tmp_path: Path, example_data: dict[str, Path], signing_key: rsa.RSAPrivateKey
) -> None:
    """A wiring bug (the MCP app served without authentication) forwards nothing."""
    async with (
        served(tmp_path, example_data, signing_key, authenticated=False) as s,
        as_user(s.url, "unused") as client,
    ):
        result = await call(client, "weather.get_forecast", {"city": "Rome"})
        assert result.is_error
        assert "internal error" in text(result)
        searched = await client.call_tool("search_tools", {"query": "weather"})
        assert searched.is_error
    [entry] = [e for e in s.audit("call") if e.get("tool") == "weather.get_forecast"]
    assert entry["status"] == "internal_error"
    assert not [e for e in s.audit() if e["event"] == "forward"]

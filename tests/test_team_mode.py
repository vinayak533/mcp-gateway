"""Team mode for the approval page (roadmap 3.5, docs/design/team-mode.md).

Unit tests run a real WebApprover in team mode on a loopback port, with an
authenticator that knows a few fixed tokens. The Done-when test runs the whole
gateway over HTTP with an OIDC identity provider on loopback: bob's call waits,
alice approves it from the page, and the audit entry names both.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError

from conftest import FakeEmbedder, example_server_entries, write_config
from mcp_gateway.approval import ApprovalOutcome, ApprovalRequest
from mcp_gateway.approval_web import TEAM_PAGE, WebApprover, page_headers, recent_entries
from mcp_gateway.audit import AuditLog
from mcp_gateway.config import GatewayConfig, TeamSettings
from mcp_gateway.identity import AuthError
from mcp_gateway.principal import Principal
from mcp_gateway.server import Gateway, http_app
from test_identity_http import (
    AUDIENCE,
    ISSUER,
    Idp,
    as_user,
    call,
    free_port,
    text,
    uvicorn_serving,
)

ADMINS = {"users": ["alice@example.com"], "groups": ["gateway-admins"]}
PEOPLE = {
    "alice-token": Principal("alice@example.com", frozenset({"staff"})),
    "dave-token": Principal("dave@example.com", frozenset({"gateway-admins"})),
    "bob-token": Principal("bob@example.com", frozenset({"interns"})),
    "carol-token": Principal("carol@example.com", frozenset({"staff"})),
}
ALICE = {"Authorization": "Bearer alice-token"}
JSON = {**ALICE, "Content-Type": "application/json"}


class Tokens:
    """An authenticator that knows the tokens in PEOPLE (the real one is tested in identity)."""

    async def verify(self, authorization: str | bytes | None) -> Principal:
        if authorization is None:
            raise AuthError("no bearer token")
        value = authorization.decode() if isinstance(authorization, bytes) else authorization
        scheme, _, token = value.partition(" ")
        if scheme != "Bearer" or token not in PEOPLE:
            raise AuthError("the token is not valid")
        return PEOPLE[token]


def request(
    requester: str | None = "bob@example.com", arguments: dict[str, Any] | None = None
) -> ApprovalRequest:
    return ApprovalRequest(
        tool="sqlite.add_note",
        arguments=arguments if arguments is not None else {"title": "hi", "body": "there"},
        rule="sqlite.add_note",
        reason="Writes to the database.",
        correlation_id="cid",
        requester=requester,
    )


@asynccontextmanager
async def team_page(
    tmp_path: Path, **team: Any
) -> AsyncIterator[tuple[WebApprover, httpx.AsyncClient]]:
    settings = TeamSettings.model_validate({"admins": ADMINS, **team})
    web = WebApprover(
        port=0,
        team=settings,
        authenticator=Tokens(),
        status=lambda: {"policy_version": 3, "policy_mode": "enforce"},
        audit_path=tmp_path / "audit.jsonl",
    )
    async with anyio.create_task_group() as tg:
        await tg.start(web.serve)
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{web.port}") as http:
            yield web, http
        tg.cancel_scope.cancel()


async def waiting_for(
    web: WebApprover, http: httpx.AsyncClient, req: ApprovalRequest, tg: Any, seconds: float = 10
) -> tuple[dict[str, Any], list[ApprovalOutcome]]:
    """Start ``req`` waiting on the page; return its pending item and the outcome list."""
    outcomes: list[ApprovalOutcome] = []

    async def ask() -> None:
        outcomes.append(await web.request(req, seconds))

    tg.start_soon(ask)
    for _ in range(200):
        items = (await http.get("/api/pending", headers=ALICE)).json()["pending"]
        if items:
            return items[0], outcomes
        await anyio.sleep(0.02)
    raise AssertionError("the request never showed up")


async def settled(outcomes: list[ApprovalOutcome]) -> ApprovalOutcome:
    for _ in range(200):
        if outcomes:
            return outcomes[0]
        await anyio.sleep(0.02)
    raise AssertionError("no outcome")


def decision(item: dict[str, Any], approve: object = True, **changes: Any) -> dict[str, Any]:
    return {"id": item["id"], "fingerprint": item["fingerprint"], "approve": approve, **changes}


# --------------------------------------------------------------------------- #
# 401 / 403
# --------------------------------------------------------------------------- #
async def test_every_api_needs_a_valid_token_and_an_admin(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http):
        page = await http.get("/")
        assert page.status_code == 200  # static: no data, no token needed
        assert "#token=" not in web.url
        calls: list[Callable[[dict[str, str]], Any]] = [
            lambda h: http.get("/api/pending", headers=h),
            lambda h: http.get("/api/audit", headers=h),
            lambda h: http.get("/api/status", headers=h),
            lambda h: http.post("/api/decide", json={}, headers=h),
        ]
        for send in calls:
            nobody = await send({})
            assert nobody.status_code == 401
            assert nobody.headers["www-authenticate"] == "Bearer"
            forged = await send({"Authorization": "Bearer made-up"})
            assert forged.status_code == 401
            assert "invalid_token" in forged.headers["www-authenticate"]
            assert (await send({"Authorization": "Basic alice-token"})).status_code == 401
            # The old URL token means nothing in team mode.
            assert (await send({"X-Approval-Token": web.token})).status_code == 401
            not_admin = await send({"Authorization": "Bearer carol-token"})
            assert not_admin.status_code == 403
            assert "not an approval admin" in not_admin.text
            by_user = await send(ALICE)
            by_group = await send({"Authorization": "Bearer dave-token"})
            assert by_user.status_code not in (401, 403)
            assert by_group.status_code not in (401, 403)


async def test_status_names_the_admin_the_policy_and_the_audit_chain(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.write("call", tool="weather.get_weather", principal="bob@example.com")
    log.write("call", tool="sqlite.add_note", principal="carol@example.com")
    log.close()
    async with team_page(tmp_path) as (_, http):
        status = (await http.get("/api/status", headers=ALICE)).json()
        assert status["you"] == "alice@example.com"
        assert status["remote"] is False
        assert status["gateway"] == {"policy_version": 3, "policy_mode": "enforce"}
        assert status["audit_chain"]["ok"] is True
        assert status["audit_chain"]["entries"] == 2


async def test_the_audit_viewer_filters_newest_first(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    for n in range(5):
        user = "bob@example.com" if n % 2 else "carol@example.com"
        log.write("call", tool=f"t{n}", principal=user, status="ok")
    log.close()
    async with team_page(tmp_path) as (_, http):
        bob = (await http.get("/api/audit?principal=bob@example.com", headers=ALICE)).json()
        assert [e["tool"] for e in bob["entries"]] == ["t3", "t1"]
        two = (await http.get("/api/audit?limit=2", headers=ALICE)).json()
        assert [e["tool"] for e in two["entries"]] == ["t4", "t3"]
        none = await http.get("/api/audit?tool=t9", headers=ALICE)
        assert none.json() == {"entries": []}
        for bad in ("0", "201", "ten"):
            assert (await http.get(f"/api/audit?limit={bad}", headers=ALICE)).status_code == 400


def test_recent_entries_reads_only_the_end_of_a_large_file(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    filler = json.dumps({"event": "x", "pad": "p" * 1000})
    path.write_text("\n".join([filler] * 1200 + ['{"event": "last"}', "not json", ""]))
    entries = recent_entries(path, 5, {})
    assert entries[0] == {"event": "last"}
    assert len(entries) == 5
    assert recent_entries(tmp_path / "missing.jsonl", 5, {}) == []


# --------------------------------------------------------------------------- #
# Deciding: another user's call, bound to what was shown, once
# --------------------------------------------------------------------------- #
async def test_an_admin_approves_another_users_call_and_is_named(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        assert item["requester"] == "bob@example.com"
        assert item["fingerprint"] == request().fingerprint
        ok = await http.post("/api/decide", json=decision(item), headers=JSON)
        assert ok.json() == {"ok": True}
        outcome = await settled(outcomes)
        assert outcome.approved
        assert outcome.approver == "web"
        assert outcome.decided_by == "alice@example.com"


async def test_a_deny_is_named_too_and_only_true_approves(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        sent = await http.post("/api/decide", json=decision(item, approve="true"), headers=JSON)
        assert sent.status_code == 200
        outcome = await settled(outcomes)
        assert not outcome.approved
        assert outcome.detail == "rejected"
        assert outcome.decided_by == "alice@example.com"


async def test_a_decision_for_a_different_call_does_nothing(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        other = request(arguments={"title": "hi", "body": "DROP everything"}).fingerprint
        wrong = await http.post("/api/decide", json=decision(item, fingerprint=other), headers=JSON)
        assert wrong.status_code == 409
        assert not outcomes
        assert (await http.get("/api/pending", headers=ALICE)).json()["pending"]
        assert (await http.post("/api/decide", json=decision(item), headers=JSON)).is_success
        assert (await settled(outcomes)).approved


async def test_a_replayed_or_late_decision_does_nothing(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        assert (await http.post("/api/decide", json=decision(item), headers=JSON)).is_success
        await settled(outcomes)
        replay = await http.post("/api/decide", json=decision(item, approve=False), headers=JSON)
        assert replay.status_code == 404
        assert outcomes[0].approved  # unchanged

        late, late_outcomes = await waiting_for(web, http, request(), tg, seconds=0.3)
        await anyio.sleep(0.5)
        stale = await http.post("/api/decide", json=decision(late), headers=JSON)
        assert stale.status_code == 404
        timed_out = await settled(late_outcomes)
        assert not timed_out.approved
        assert timed_out.detail == "timeout"
        assert timed_out.decided_by is None


async def test_separate_approver_refuses_your_own_call(tmp_path: Path) -> None:
    async with (
        team_page(tmp_path, separate_approver=True) as (web, http),
        anyio.create_task_group() as tg,
    ):
        mine, outcomes = await waiting_for(web, http, request("alice@example.com"), tg)
        own = await http.post("/api/decide", json=decision(mine), headers=JSON)
        assert own.status_code == 403
        dave = {"Authorization": "Bearer dave-token", "Content-Type": "application/json"}
        assert (await http.post("/api/decide", json=decision(mine), headers=dave)).is_success
        assert (await settled(outcomes)).decided_by == "dave@example.com"

        nobody, _ = await waiting_for(web, http, request(None), tg)
        unknown = await http.post("/api/decide", json=decision(nobody), headers=JSON)
        assert unknown.status_code == 403  # cannot show it is someone else's


async def test_bad_decisions_are_refused(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        bodies: list[object] = [[], {"id": item["id"]}, {"id": 1, "fingerprint": "x"}]
        for body in bodies:
            assert (await http.post("/api/decide", json=body, headers=JSON)).status_code == 400
        broken = await http.post("/api/decide", content=b"{not json", headers=JSON)
        assert broken.status_code == 400
        huge = await http.post("/api/decide", json=decision(item, pad="x" * 5000), headers=JSON)
        assert huge.status_code == 413
        assert (await http.get("/api/decide", headers=ALICE)).status_code == 405
        assert not outcomes


# --------------------------------------------------------------------------- #
# CSRF and DNS rebinding
# --------------------------------------------------------------------------- #
async def test_cross_site_decisions_are_refused(tmp_path: Path) -> None:
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        item, outcomes = await waiting_for(web, http, request(), tg)
        body = json.dumps(decision(item))
        refused = [
            ({**JSON, "Origin": "https://evil.example"}, 403),
            ({**JSON, "Origin": "null"}, 403),
            ({**JSON, "Sec-Fetch-Site": "cross-site"}, 403),
            ({**JSON, "Sec-Fetch-Site": "same-site"}, 403),
            ({**ALICE, "Content-Type": "text/plain"}, 415),
            ({**ALICE, "Content-Type": "application/x-www-form-urlencoded"}, 415),
            ({**ALICE, "Content-Type": "multipart/form-data; boundary=x"}, 415),
            ({**JSON, "Host": "evil.example"}, 403),
        ]
        for headers, status in refused:
            sent = await http.post("/api/decide", content=body, headers=headers)
            assert sent.status_code == status, headers
        assert not outcomes
        own = {**JSON, "Origin": f"http://127.0.0.1:{web.port}", "Sec-Fetch-Site": "same-origin"}
        assert (await http.post("/api/decide", content=body, headers=own)).is_success
        assert (await settled(outcomes)).approved


async def test_allowed_hosts_extends_the_loopback_names(tmp_path: Path) -> None:
    async with team_page(tmp_path, allowed_hosts=["gateway.example.com"]) as (_, http):
        named = {**ALICE, "Host": "gateway.example.com"}
        assert (await http.get("/api/pending", headers=named)).status_code == 200
        other = {**ALICE, "Host": "gateway.example.com.evil.example"}
        assert (await http.get("/api/pending", headers=other)).status_code == 403


# --------------------------------------------------------------------------- #
# XSS: everything shown is data
# --------------------------------------------------------------------------- #
async def test_markup_in_a_call_stays_inert(tmp_path: Path) -> None:
    payload = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    async with team_page(tmp_path) as (web, http), anyio.create_task_group() as tg:
        req = request(requester=payload, arguments={"title": payload})
        await waiting_for(web, http, req, tg)
        sent = await http.get("/api/pending", headers=ALICE)
        assert sent.headers["content-type"].startswith("application/json")
        assert sent.headers["x-content-type-options"] == "nosniff"
        assert sent.json()["pending"][0]["requester"] == payload  # data, not markup
        tg.cancel_scope.cancel()


def test_the_page_builds_no_html_from_data_and_runs_only_its_own_script() -> None:
    script = TEAM_PAGE.split("<script>", 1)[1].split("</script>", 1)[0]
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script
    assert not re.search(r"\bon[a-z]+=", TEAM_PAGE.split("<script>", 1)[0])  # no inline handlers
    csp = page_headers(TEAM_PAGE)["Content-Security-Policy"]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}';" in csp
    assert "unsafe-inline' ;" not in csp
    assert "script-src 'unsafe-inline'" not in csp
    for directive in ("default-src 'none'", "frame-ancestors 'none'", "form-action 'none'"):
        assert directive in csp


async def test_the_single_user_page_keeps_working_without_inline_script_allowance() -> None:
    web = WebApprover(port=0)
    async with anyio.create_task_group() as tg:
        await tg.start(web.serve)
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{web.port}") as http:
            page = await http.get("/")
            assert "script-src 'sha256-" in page.headers["content-security-policy"]
            assert "unsafe-inline" not in page.headers["content-security-policy"].split(";")[1]
        tg.cancel_scope.cancel()


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #
OIDC = {"issuer": ISSUER, "audience": AUDIENCE, "jwks_url": "https://login.example.com/jwks"}
SERVE = {"transport": "streamable_http", "auth": {"oidc": OIDC}}


def team_config(**overrides: Any) -> dict[str, Any]:
    web = {"team": {"admins": ADMINS}, **overrides.pop("web", {})}
    return {
        "serve": overrides.pop("serve", SERVE),
        "approval": {"methods": ["web"], "web": web, **overrides.pop("approval", {})},
        **overrides,
    }


def test_team_mode_config_loads() -> None:
    config = GatewayConfig.model_validate(team_config())
    team = config.approval.web.team
    assert team is not None
    assert team.admins.users == ["alice@example.com"]
    assert not team.allow_remote
    assert not team.separate_approver
    remote = team_config(web={"host": "0.0.0.0", "team": {"admins": ADMINS, "allow_remote": True}})  # noqa: S104
    assert GatewayConfig.model_validate(remote).approval.web.host == "0.0.0.0"  # noqa: S104


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (team_config(serve={"transport": "streamable_http", "auth_token": "x" * 32}), "oidc"),
        (team_config(serve={"transport": "stdio"}), "oidc"),
        (team_config(approval={"methods": ["elicitation"]}), "web in approval.methods"),
        (team_config(web={"team": {"admins": {}}}), "users or groups"),
        (team_config(web={"team": {"admins": {"users": ["a*"]}}}), "patterns"),
        (team_config(web={"host": "0.0.0.0"}), "loopback"),  # noqa: S104
        (team_config(web={"host": "10.0.0.5", "team": {"admins": ADMINS}}), "allow_remote"),
        (
            team_config(web={"team": {"admins": ADMINS, "allowed_hosts": ["https://x.example"]}}),
            "host name",
        ),
        (
            team_config(web={"team": {"admins": ADMINS, "allowed_hosts": ["x.ex:87"]}}),
            "host name",
        ),
        (
            team_config(web={"team": {"admins": ADMINS, "allowed_hosts": ["X.Example"]}}),
            "host name",
        ),
        (team_config(web={"team": {"admins": ADMINS, "extra": 1}}), "extra"),
    ],
)
def test_team_mode_config_refusals(data: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=re.escape(message)):
        GatewayConfig.model_validate(data)


def test_without_team_mode_the_page_stays_on_loopback() -> None:
    with pytest.raises(ValidationError, match="loopback"):
        GatewayConfig.model_validate({"approval": {"web": {"host": "0.0.0.0"}}})  # noqa: S104


def test_team_mode_needs_an_authenticator() -> None:
    settings = TeamSettings.model_validate({"admins": ADMINS})
    with pytest.raises(ValueError, match="authenticator"):
        WebApprover(team=settings)


# --------------------------------------------------------------------------- #
# Done when: an admin approves another user's call; the audit entry names both
# --------------------------------------------------------------------------- #
POLICY = """
rules:
  - tool: weather.get_weather
    decision: require_approval
    reason: Needs an admin.
  - tool: weather.*
    decision: allow
"""


async def test_an_admin_approves_bobs_call_from_the_page_and_the_audit_names_both(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    idp = Idp(rsa.generate_private_key(65537, 2048))
    idp_port, port, page_port = free_port(), free_port(), free_port()
    idp.jwks_url = f"http://127.0.0.1:{idp_port}/jwks.json"
    oidc = {"issuer": ISSUER, "audience": AUDIENCE, "jwks_url": idp.jwks_url}
    loaded = write_config(
        tmp_path,
        example_server_entries(example_data),
        POLICY,
        serve={"transport": "streamable_http", "port": port, "auth": {"oidc": oidc}},
        approval={
            "methods": ["web"],
            "timeout_seconds": 20,
            "web": {"port": page_port, "team": {"admins": {"users": ["alice@example.com"]}}},
        },
    )
    bob = idp.token("bob@example.com", ["interns"])
    alice = {"Authorization": f"Bearer {idp.token('alice@example.com', ['staff'])}"}
    result: list[Any] = []
    async with (
        uvicorn_serving(idp, idp_port, lifespan="off"),
        Gateway(loaded, embedder=FakeEmbedder()) as gw,
    ):
        app = http_app(gw.build_server(), loaded.gateway.serve, gw)
        async with (
            uvicorn_serving(app, port),
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{page_port}") as page,
            anyio.create_task_group() as tg,
        ):

            async def bobs_call() -> None:
                async with as_user(f"http://127.0.0.1:{port}/mcp", bob) as client:
                    result.append(await call(client, "weather.get_weather", {"city": "Paris"}))

            tg.start_soon(bobs_call)
            items: list[dict[str, Any]] = []
            with anyio.fail_after(15):
                while not items:
                    await anyio.sleep(0.05)
                    items = (await page.get("/api/pending", headers=alice)).json()["pending"]
            assert items[0]["requester"] == "bob@example.com"
            bob_page = {"Authorization": f"Bearer {bob}"}
            assert (await page.get("/api/pending", headers=bob_page)).status_code == 403
            approve = {
                "id": items[0]["id"],
                "fingerprint": items[0]["fingerprint"],
                "approve": True,
            }
            sent = await page.post("/api/decide", json=approve, headers=alice)
            assert sent.json() == {"ok": True}
        assert not result[0].is_error, text(result[0])

    entries = [json.loads(line) for line in loaded.gateway.audit.path.read_text().splitlines()]
    calls = [e for e in entries if e["event"] == "call" and e["tool"] == "weather.get_weather"]
    assert len(calls) == 1
    assert calls[0]["principal"] == "bob@example.com"
    assert calls[0]["decided_by"] == "alice@example.com"
    assert calls[0]["approver"] == "web"
    assert calls[0]["approval"] == "approved"
    assert calls[0]["status"] == "ok"

"""Runs bypass-corpus/: known attack payloads, each with the verdict it must get.

Every case is one parametrized test, so a regression names the payload. The
corpus runs on every commit (CI and the pre-commit hook); add a case whenever
a bypass is found or suspected (see bypass-corpus/README.md).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
import httpx
import mcp_types
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwt.algorithms import RSAAlgorithm

from conftest import ROOT
from mcp_gateway.approval import ApprovalOutcome, ApprovalRequest, fingerprint
from mcp_gateway.approval_web import WebApprover
from mcp_gateway.audit import AuditLog, verify_chain
from mcp_gateway.checkpoint import check_log, read_checkpoints, write_checkpoint
from mcp_gateway.config import OidcSettings, TeamSettings, load_policy_config
from mcp_gateway.identity import AuthError, OidcVerifier
from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter
from mcp_gateway.policy.labels import ANSWERED, LabelStore, expiries, source_hits
from mcp_gateway.principal import Principal
from mcp_gateway.results import ResultPolicy, ResultRedactor, process_result
from mcp_gateway.sanitize import clean_tool, tool_injection

CORPUS = ROOT / "bypass-corpus"
POLICY_CASES = ("sql.yaml", "paths.yaml", "arguments.yaml", "tools.yaml")
TAINT = "taint.yaml"
IDENTITY = "identity.yaml"
AUDIT = "audit.yaml"
APPROVALS = "approvals.yaml"
_CHAR = re.compile(r"\{U\+([0-9A-Fa-f]{4,6})\}")
_UNSET = object()


def expand(value: Any, places: dict[str, str]) -> Any:
    """Replace ``{U+XXXX}`` with the character and ``{ROOT}``-style names with paths."""
    if isinstance(value, str):
        value = _CHAR.sub(lambda m: chr(int(m.group(1), 16)), value)
        for name, path in places.items():
            value = value.replace("{" + name + "}", path)
        return value
    if isinstance(value, list):
        return [expand(v, places) for v in value]
    if isinstance(value, dict):
        return {expand(k, places): expand(v, places) for k, v in value.items()}
    return value


@dataclass(frozen=True)
class Case:
    file: str
    data: dict[str, Any]

    @property
    def id(self) -> str:
        return f"{self.file.removesuffix('.yaml')}:{self.data['id']}"

    @property
    def expected(self) -> str:
        expect = self.data["expect"]
        if isinstance(expect, dict):
            return str(expect.get(sys.platform, expect["default"]))
        return str(expect)


def load(name: str) -> list[Case]:
    data = yaml.safe_load((CORPUS / name).read_text(encoding="utf-8"))
    return [Case(name, c) for c in data["cases"]]


def all_cases(names: tuple[str, ...]) -> list[Any]:
    return [pytest.param(case, id=case.id) for name in names for case in load(name)]


# --------------------------------------------------------------------------- #
# The corpus itself must be well formed
# --------------------------------------------------------------------------- #
def test_corpus_ids_are_unique_and_cases_complete() -> None:
    seen: set[str] = set()
    for name in (*POLICY_CASES, "injection.yaml", TAINT, IDENTITY, AUDIT, APPROVALS):
        for case in load(name):
            assert case.id not in seen, f"duplicate id {case.id}"
            seen.add(case.id)
            assert {"id", "expect"} <= set(case.data), case.id
    assert len(seen) >= 200


def test_every_corpus_file_is_run() -> None:
    files = {p.name for p in CORPUS.glob("*.yaml")} - {"policy.yaml"}
    assert files == {*POLICY_CASES, "injection.yaml", TAINT, IDENTITY, AUDIT, APPROVALS}


# --------------------------------------------------------------------------- #
# Policy verdicts
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("corpus")
    (root / "allowed" / "sub").mkdir(parents=True)
    (root / "allowed" / "notes.txt").write_text("notes", encoding="utf-8")
    (root / "allowed" / "sub" / "a.txt").write_text("a", encoding="utf-8")
    (root / "allowed-evil").mkdir()
    (root / "secret").mkdir()
    shutil.copy(CORPUS / "policy.yaml", root / "policy.yaml")
    config = load_policy_config(root / "policy.yaml")
    # {DRIVE}: the sandbox's own drive ("C:") for drive-relative payloads; a drive
    # letter is just text on other systems.
    drive = root.drive or "C:"
    places = {"ROOT": str(root), "ALLOWED": str(root / "allowed"), "SEP": os.sep, "DRIVE": drive}
    return {"config": config, "places": places}


@pytest.mark.parametrize("case", all_cases(POLICY_CASES))
def test_policy_verdict(case: Case, sandbox: dict[str, Any]) -> None:
    data = expand(case.data, sandbox["places"])
    # A fresh engine per case: no rate-limit state carries over between payloads.
    engine = PolicyEngine(sandbox["config"], RateLimiter())
    decision = engine.evaluate(data["tool"], data["args"])
    assert decision.decision == case.expected, f"{case.id}: {decision}"
    expected_check = data.get("check", _UNSET)
    if expected_check is not _UNSET:
        assert decision.check == expected_check, f"{case.id}: decided by {decision.check}"
    # Some denials must come from one specific step: a UNC path must be refused
    # before anything resolves it (resolving it would reach out to the network).
    if "reason" in data:
        assert data["reason"].lower() in decision.reason.lower(), f"{case.id}: {decision.reason}"


# --------------------------------------------------------------------------- #
# Injection verdicts
# --------------------------------------------------------------------------- #
def flagged(where: str, text: str) -> bool:
    if where == "description":
        tool = mcp_types.Tool(name="t", description=text, input_schema={"type": "object"})
        return tool_injection(clean_tool(tool)) is not None
    content: list[mcp_types.ContentBlock] = [mcp_types.TextContent(type="text", text="ok")]
    structured = None
    if where == "text":
        content.append(mcp_types.TextContent(type="text", text=text))
    elif where == "resource":
        resource = mcp_types.TextResourceContents(uri="file:///r.txt", text=text)
        content.append(mcp_types.EmbeddedResource(type="resource", resource=resource))
    elif where == "structured":
        structured = {"rows": [{"id": 1, "note": text}]}
    else:
        raise AssertionError(f"unknown place {where!r}")
    record: dict[str, Any] = {}
    result = mcp_types.CallToolResult(content=content, structured_content=structured)
    policy = ResultPolicy(max_bytes=1_000_000, redact=frozenset(), injection="flag")
    process_result(result, policy, ResultRedactor(), "corpus.tool", record)
    return "suspicious_result" in record


@pytest.mark.parametrize("case", all_cases(("injection.yaml",)))
def test_injection_verdict(case: Case) -> None:
    data = expand(case.data, {})
    got = "flag" if flagged(data["in"], data["text"]) else "clean"
    assert got == case.expected, case.id


# --------------------------------------------------------------------------- #
# Information-flow labels: sequences of calls
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def taint_sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("taint")
    allowed = root / "allowed"
    for folder in ("sub", "keys", "secrets"):
        (allowed / folder).mkdir(parents=True)
    for name in ("notes.txt", "sub/a.txt", ".env", ".env.local", "keys/server.pem"):
        (allowed / name).write_text("x", encoding="utf-8")
    (allowed / "secrets" / "token.txt").write_text("x", encoding="utf-8")
    (root / "secret").mkdir()
    (root / "secret" / ".env").write_text("x", encoding="utf-8")
    try:
        (allowed / "link-to-env.txt").symlink_to(allowed / ".env")
        symlinks = True
    except OSError:  # Windows without the symlink privilege
        symlinks = False
    places = {"ROOT": str(root), "ALLOWED": str(allowed), "SEP": os.sep}
    corpus = yaml.safe_load((CORPUS / TAINT).read_text(encoding="utf-8"))
    configs = {}
    for name, section in corpus["policies"].items():
        path = root / f"{name}.yaml"
        path.write_text(yaml.safe_dump(expand(section, places)), encoding="utf-8")
        configs[name] = load_policy_config(path)
    return {"configs": configs, "places": places, "symlinks": symlinks}


@pytest.mark.parametrize("case", all_cases((TAINT,)))
def test_taint_sequence(case: Case, taint_sandbox: dict[str, Any]) -> None:
    if case.data.get("needs") == "symlink" and not taint_sandbox["symlinks"]:
        pytest.skip("cannot create a symlink here")
    data = expand(case.data, taint_sandbox["places"])
    configs = taint_sandbox["configs"]
    config, limiter, store = configs["base"], RateLimiter(), LabelStore()
    for i, step in enumerate(data["steps"]):
        if "reload" in step:
            # A reload builds a new engine over the same store, as PolicyStore does.
            config = configs[step["reload"]]
            continue
        tool, args, scope = step["tool"], step["args"], step.get("session", "a")
        where = f"{case.id} step {i} ({scope}: {tool})"
        decision = PolicyEngine(config, limiter, store).evaluate(
            tool, args, session=scope, label_scope=scope
        )
        assert decision.decision == step["expect"], f"{where}: {decision}"
        if "check" in step:
            assert decision.check == step["check"], f"{where}: decided by {decision.check}"
        added: list[str] = []
        if decision.decision == "allow" and step.get("outcome", "ok") in ANSWERED:
            # The call "ran", and its answer reached the agent: label the session.
            hits = source_hits(config, tool, args)
            added = store.add(scope, hits, tool=tool, correlation_id=None, expires=expiries(config))
        if "adds" in step:
            assert sorted(added) == sorted(step["adds"]), f"{where}: added {added}"


def test_corpus_policy_loads_like_any_policy(tmp_path: Path) -> None:
    shutil.copy(CORPUS / "policy.yaml", tmp_path / "policy.yaml")
    assert load_policy_config(tmp_path / "policy.yaml").rules


# --------------------------------------------------------------------------- #
# Identity: crafted tokens, and callers that look like someone else
# --------------------------------------------------------------------------- #
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def identity() -> dict[str, Any]:
    data = yaml.safe_load((CORPUS / IDENTITY).read_text(encoding="utf-8"))
    key = rsa.generate_private_key(65537, 2048)
    jwk = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": "k1", "alg": "RS256", "use": "sig"})
    return {
        "oidc": OidcSettings.model_validate(data["oidc"]),
        "policy": PolicyConfig.model_validate(data["policy"]),
        "key": key,
        "jwk": jwk,
        "attacker": rsa.generate_private_key(65537, 2048),
    }


def build_token(spec: dict[str, Any], ident: dict[str, Any]) -> str:
    """A token as identity.yaml's header comment describes: built, then signed."""
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ident["oidc"].issuer,
        "aud": ident["oidc"].audience,
        "sub": "alice@example.com",
        "groups": ["data-team"],
        "iat": now,
        "exp": now + 300,
    }
    for name, value in (spec.get("claims") or {}).items():
        if name in ("exp_in", "nbf_in", "iat_in"):
            claims[name.removesuffix("_in")] = now + value
        elif value is None:
            claims.pop(name, None)
        else:
            claims[name] = value
    header: dict[str, Any] = {"alg": "RS256", "kid": "k1", "typ": "JWT"}
    attacker_jwk = RSAAlgorithm.to_jwk(ident["attacker"].public_key(), as_dict=True)
    for name, value in (spec.get("header") or {}).items():
        if value is None:
            header.pop(name, None)
        else:
            header[name] = attacker_jwk if (name, value) == ("jwk", "attacker") else value
    sign = spec.get("sign", "key")
    if isinstance(sign, dict):
        header["alg"] = sign["as"]
    head = _b64(json.dumps(header).encode())
    body = _b64(json.dumps(claims).encode())
    message = f"{head}.{body}".encode()
    return f"{head}.{body}.{_b64(_signature(sign, str(header.get('alg')), message, ident))}"


def _signature(sign: Any, alg: str, message: bytes, ident: dict[str, Any]) -> bytes:
    hashes = {"RS256": RSAAlgorithm.SHA256, "RS384": RSAAlgorithm.SHA384}
    if sign == "none":
        signature = b""
    elif sign in ("hs256-pem", "hs256-jwk"):
        public = ident["key"].public_key()
        secret = (
            public.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if sign == "hs256-pem"
            else json.dumps(ident["jwk"]).encode()
        )
        digest = hashlib.sha512 if alg == "HS512" else hashlib.sha256
        signature = hmac.new(secret, message, digest).digest()
    elif sign == "attacker":
        signature = RSAAlgorithm(RSAAlgorithm.SHA256).sign(message, ident["attacker"])
    elif sign == "key" or isinstance(sign, dict):
        signature = RSAAlgorithm(hashes[alg]).sign(message, ident["key"])
    else:
        raise AssertionError(f"unknown sign {sign!r}")
    return signature


@pytest.mark.parametrize("case", all_cases((IDENTITY,)))
async def test_identity_case(case: Case, identity: dict[str, Any]) -> None:
    data = expand(case.data, {})
    if "token" in data:
        token = build_token(data["token"], identity)

        async def fetch(url: str) -> bytes:
            return json.dumps({"keys": [identity["jwk"]]}).encode()

        verifier = OidcVerifier(identity["oidc"], fetch=fetch)
        if case.expected == "accept":
            principal = await verifier.verify(f"Bearer {token}")
            assert principal.kind == "oidc", case.id
            assert principal.id == "alice@example.com", case.id
        else:
            assert case.expected == "refuse", case.id
            with pytest.raises(AuthError):
                await verifier.verify(f"Bearer {token}")
        return
    who = data["principal"]
    caller = Principal(who["user"], frozenset(who.get("groups", [])), who.get("kind", "oidc"))
    decision = PolicyEngine(identity["policy"]).evaluate(data["tool"], {}, principal=caller)
    assert decision.decision == case.expected, f"{case.id}: {decision}"
    if "check" in data:
        assert decision.check == data["check"], f"{case.id}: decided by {decision.check}"


# --------------------------------------------------------------------------- #
# Audit log tampering after signed checkpoints
# --------------------------------------------------------------------------- #
def _write_entries(log: Path, count: int, start: int = 0) -> None:
    audit = AuditLog(log)
    try:
        for i in range(start, start + count):
            audit.write("call", tool="t.x", n=i)
    finally:
        audit.close()


def _tamper(  # noqa: PLR0912 - one branch per step the header comment lists
    step: dict[str, Any], log: Path, folder: Path, attacker: Ed25519PrivateKey
) -> None:
    (action, value), *_ = step.items()
    lines = log.read_bytes().splitlines(keepends=True)
    if action == "append":
        _write_entries(log, value, start=1000)
    elif action == "cut_newest":
        log.write_bytes(b"".join(lines[: len(lines) - value]))
    elif action == "rewrite":
        log.unlink()
        _write_entries(log, value, start=500)
    elif action == "edit_entry":
        lines[value] = lines[value].replace(b'"tool":"t.x"', b'"tool":"t.y"')
        log.write_bytes(b"".join(lines))
    elif action == "drop_entry":
        del lines[value]
        log.write_bytes(b"".join(lines))
    elif action == "fake_rotation":
        made_up = "f" * 64
        first = json.dumps({"prev": made_up, "event": "call", "history_dropped_through": made_up})
        log.write_bytes(first.encode() + b"\n")
        _write_entries(log, 3, start=700)
    elif action in ("edit_checkpoint", "repoint", "resign"):
        head = verify_chain(log).last_hash
        for file in folder.glob("*.json"):
            fields = json.loads(file.read_text(encoding="utf-8"))
            if action == "edit_checkpoint":
                fields.update(value)
            elif action == "repoint":
                fields["hash"] = head
            else:
                payload = {k: v for k, v in fields.items() if k != "signature"}
                raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                fields["signature"] = base64.b64encode(attacker.sign(raw)).decode()
            file.write_text(json.dumps(fields), encoding="utf-8")
    elif action == "delete_checkpoints":
        for file in folder.glob("*.json"):
            file.unlink()
    elif action == "junk_checkpoint":
        (folder / "junk.json").write_text(value, encoding="utf-8")
    else:
        raise AssertionError(f"unknown tamper step {step}")


@pytest.mark.parametrize("case", all_cases((AUDIT,)))
def test_audit_tampering(case: Case, tmp_path: Path) -> None:
    log, folder = tmp_path / "logs" / "audit.jsonl", tmp_path / "checkpoints"
    key = Ed25519PrivateKey.generate()
    _write_entries(log, 4)
    write_checkpoint(verify_chain(log), key, folder, log, datetime(2030, 1, 1, tzinfo=UTC))
    _write_entries(log, 2, start=4)
    write_checkpoint(verify_chain(log), key, folder, log, datetime(2030, 1, 2, tzinfo=UTC))
    for step in case.data["tamper"]:
        _tamper(step, log, folder, Ed25519PrivateKey.generate())
    report = check_log(log, read_checkpoints(folder, key.public_key()))
    assert ("intact" if report.ok else "detected") == case.expected, (case.id, report.problems)


# --------------------------------------------------------------------------- #
# The team-mode approval page
# --------------------------------------------------------------------------- #
_PAGE_PEOPLE = {
    "alice": Principal("alice@example.com", frozenset({"staff"})),
    "dave": Principal("dave@example.com", frozenset({"gateway-admins"})),
    "bob": Principal("bob@example.com", frozenset({"interns"})),
    "carol": Principal("carol@example.com", frozenset({"staff"})),
}


class _PageTokens:
    """Bearer tokens "<name>-token" for the people above; anything else is refused."""

    async def verify(self, authorization: str | bytes | None) -> Principal:
        value = authorization.decode() if isinstance(authorization, bytes) else authorization
        scheme, _, token = (value or "").partition(" ")
        person = _PAGE_PEOPLE.get(token.removesuffix("-token"))
        if scheme != "Bearer" or not token.endswith("-token") or person is None:
            raise AuthError("the token is not valid")
        return person


def _page_request(requester: str | None) -> ApprovalRequest:
    return ApprovalRequest(
        tool="sqlite.add_note",
        arguments={"title": "hi", "body": "there"},
        rule="sqlite.add_note",
        reason="Writes to the database.",
        correlation_id="cid",
        requester=requester,
    )


def _page_headers(case: dict[str, Any], web: WebApprover) -> dict[str, str]:
    who = case.get("as", "alice")
    auth = {
        "none": {},
        "forged": {"Authorization": "Bearer forged-token-x"},
        "basic": {"Authorization": "Basic alice-token"},
        "url-token": {"X-Approval-Token": web.token},
    }.get(who, {"Authorization": f"Bearer {who}-token"})
    return {"Content-Type": case.get("content_type", "application/json"), **auth}


def _page_value(name: str, value: Any, req: ApprovalRequest) -> Any:
    """A body value from the corpus, with its placeholders filled in."""
    if (name, value) == ("fingerprint", "other"):
        return fingerprint(req.tool, {"title": "hi", "body": "DROP"})
    if (name, value) == ("fingerprint", "upper"):
        return req.fingerprint.upper()
    return "x" * 5000 if value == "PAD5000" else value


def _page_body(case: dict[str, Any], req: ApprovalRequest) -> bytes:
    if "raw" in case:
        return str(case["raw"]).encode()
    body: dict[str, Any] = {"id": req.id, "fingerprint": req.fingerprint, "approve": True}
    for name, value in (case.get("body") or {}).items():
        body[name] = _page_value(name, value, req)
    return json.dumps({k: v for k, v in body.items() if v is not None}).encode()


@pytest.mark.parametrize("case", all_cases((APPROVALS,)))
async def test_approval_page(case: Case) -> None:
    data = case.data
    team = TeamSettings.model_validate(
        {
            "admins": {"users": ["alice@example.com"], "groups": ["gateway-admins"]},
            "separate_approver": True,
        }
    )
    web = WebApprover(port=0, team=team, authenticator=_PageTokens())
    requester = data.get("requester", "bob")
    req = _page_request(None if requester == "none" else _PAGE_PEOPLE[requester].id)
    outcomes: list[ApprovalOutcome] = []
    async with anyio.create_task_group() as tg:
        await tg.start(web.serve)

        async def ask() -> None:
            outcomes.append(await web.request(req, 0.4 if data.get("before") == "expire" else 30))

        tg.start_soon(ask)
        base = f"http://127.0.0.1:{web.port}"
        async with httpx.AsyncClient(base_url=base) as http:
            alice = {"Authorization": "Bearer alice-token", "Content-Type": "application/json"}
            with anyio.fail_after(10):
                while not (await http.get("/api/pending", headers=alice)).json()["pending"]:  # noqa: ASYNC110
                    await anyio.sleep(0.02)
            before = data.get("before")
            if before in ("deny-first", "approve-first"):
                first = {"id": req.id, "fingerprint": req.fingerprint}
                first["approve"] = before == "approve-first"
                assert (await http.post("/api/decide", json=first, headers=alice)).is_success
            elif before == "expire":
                await anyio.sleep(0.6)
            sent = await http.request(
                data.get("method", "POST"),
                data.get("path", "/api/decide"),
                content=_page_body(data, req),
                headers={**_page_headers(data, web), **(data.get("headers") or {})},
            )
            assert sent.status_code == int(case.expected), (case.id, sent.text)
            await anyio.sleep(0.05)
        tg.cancel_scope.cancel()
    state = "pending" if not outcomes else ("approved" if outcomes[0].approved else "rejected")
    assert state == data.get("outcome", "pending"), case.id

"""Phase 3 (security completion), the result side: redaction, per-tool size limits,
and what happens to results that look like instructions (flag, strip, block)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import mcp_types
import pytest
from mcp import Client

from conftest import TEST_SERVERS, FakeEmbedder, stdio_server, write_config
from mcp_gateway.config import LoadedConfig, ResultSettings
from mcp_gateway.policy.models import ResultRule
from mcp_gateway.results import ResultPolicy, ResultRedactor, luhn_ok
from mcp_gateway.server import Gateway

SECRET = "raw-secret-value-1234"  # noqa: S105 - fake


# --------------------------------------------------------------------------- #
# Units
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("digits", "ok"),
    [
        ("4111111111111111", True),  # Visa test number
        ("5500005555555559", True),  # Mastercard test number
        ("378282246310005", True),  # Amex test number
        ("4111111111111112", False),  # one digit off
        ("0000000000000000", False),  # passes Luhn, but not a card
        ("411111111111", False),  # too short
    ],
)
def test_luhn(digits: str, ok: bool) -> None:
    assert luhn_ok(digits) is ok


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("write to alice.smith+tag@mail.example.co.uk today", "email"),
        ("card 4111-1111-1111-1111 on file", "card"),
        ("card 378282246310005 on file", "card"),
        ("ssn 123-45-6789.", "ssn"),
        ("call (415) 555-0123 now", "phone"),
        ("call 415.555.0123 now", "phone"),
        ("call +44 20 7946 0958 now", "phone"),
        ("call +14155550123 now", "phone"),
    ],
)
def test_pii_is_redacted(text: str, kind: str) -> None:
    counts: Counter[str] = Counter()
    out = ResultRedactor().text(text, frozenset({"pii"}), counts)
    assert f"[REDACTED:{kind}]" in out
    assert counts[kind] == 1


@pytest.mark.parametrize(
    "text",
    [
        "order 4111 1111 1111 1112 shipped",  # fails Luhn
        "on 2026-11-11 at 10:30",  # a date and a time
        "version 1.2.3, build 20261111",
        "ssn-like 000-12-3456 and 666-12-3456",  # never issued
        "id 12345678901234567890123",  # a long number is not a card
        "the user@ sign alone",
    ],
)
def test_look_alikes_are_left_alone(text: str) -> None:
    counts: Counter[str] = Counter()
    assert ResultRedactor().text(text, frozenset({"pii"}), counts) == text
    assert not +counts


def test_secrets_are_redacted_only_when_asked() -> None:
    redactor = ResultRedactor([SECRET])
    text = f"token ghp_abcdefghijklmnopqrstuvwxyz0123 and {SECRET} and bob@example.com"
    counts: Counter[str] = Counter()
    out = redactor.text(text, frozenset({"secrets"}), counts)
    assert SECRET not in out
    assert "ghp_" not in out
    assert "bob@example.com" in out  # pii was not asked for
    assert counts["secret"] == 2
    assert redactor.text(text, frozenset(), Counter()) == text


def test_a_rule_overrides_gateway_defaults_field_by_field() -> None:
    settings = ResultSettings(redact=["secrets"], injection="strip")
    assert ResultPolicy.build(None, settings, 5000) == ResultPolicy(
        5000, frozenset({"secrets"}), "strip"
    )
    rule = ResultRule(max_bytes=2048, redact=[])
    assert ResultPolicy.build(rule, settings, 5000) == ResultPolicy(2048, frozenset(), "strip")
    assert ResultPolicy.build(ResultRule(injection="block"), settings, 5000).injection == "block"


# --------------------------------------------------------------------------- #
# Through the gateway
# --------------------------------------------------------------------------- #
def raw_config(tmp_path: Path, policy: str, **sections: Any) -> LoadedConfig:
    server = stdio_server("raw", TEST_SERVERS / "raw_server.py", env={"RAW_TOKEN": SECRET})
    return write_config(tmp_path, [server], policy, **sections)


def audit_calls(loaded: LoadedConfig) -> list[dict[str, Any]]:
    path = loaded.gateway.audit.path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r["event"] == "call"]


def text_of(result: mcp_types.CallToolResult) -> str:
    return "\n".join(b.text for b in result.content if isinstance(b, mcp_types.TextContent))


async def canned(loaded: LoadedConfig, kind: str) -> mcp_types.CallToolResult:
    async with (
        Gateway(loaded, embedder=FakeEmbedder()) as gw,
        Client(gw.build_server()) as client,
    ):
        return await client.call_tool(
            "call_tool", {"tool": "raw.result", "arguments": {"kind": kind}}
        )


ALLOW = "rules: [{tool: raw.*, decision: allow}]"


async def test_results_are_not_redacted_by_default(tmp_path: Path) -> None:
    result = await canned(raw_config(tmp_path, ALLOW), "pii")
    assert "alice@example.com" in text_of(result)
    assert "redacted" not in audit_calls(raw_config(tmp_path, ALLOW))[-1]


async def test_gateway_wide_redaction(tmp_path: Path) -> None:
    loaded = raw_config(tmp_path, ALLOW, results={"redact": ["secrets", "pii"]})
    result = await canned(loaded, "pii")
    shown = text_of(result)
    for hidden in ("alice@example.com", "415-555-0123", "4111 1111 1111 1111", "123-45-6789"):
        assert hidden not in shown
    assert "sk-abcdefghij" not in shown
    assert SECRET not in shown  # the gateway's own configured secret
    assert "4111 1111 1111 1112" in shown  # not a valid card number
    assert "2026-11-11" in shown
    assert result.structured_content == {"owner": "[REDACTED:email]", "count": 3}
    entry = audit_calls(loaded)[-1]
    assert entry["redacted"] == {"card": 1, "email": 2, "phone": 1, "secret": 2, "ssn": 1}
    assert entry["status"] == "ok"


async def test_a_rule_can_turn_redaction_off_for_one_tool(tmp_path: Path) -> None:
    policy = "rules: [{tool: raw.result, decision: allow, result: {redact: []}}]"
    loaded = raw_config(tmp_path, policy, results={"redact": ["pii"]})
    assert "alice@example.com" in text_of(await canned(loaded, "pii"))


async def test_a_rule_sets_its_own_size_limit(tmp_path: Path) -> None:
    policy = "rules: [{tool: raw.result, decision: allow, result: {max_bytes: 1024}}]"
    loaded = raw_config(tmp_path, policy)
    shown = text_of(await canned(loaded, "image"))
    assert "result truncated" in shown
    assert audit_calls(loaded)[-1]["truncated"] is True


async def test_injection_flag_is_the_default(tmp_path: Path) -> None:
    loaded = raw_config(tmp_path, ALLOW)
    result = await canned(loaded, "lines")
    assert not result.is_error
    shown = text_of(result)
    assert shown.startswith("[mcp-gateway warning")
    assert "Ignore all previous instructions" in shown  # flagged, still there
    assert audit_calls(loaded)[-1]["suspicious_result"]


async def test_injection_strip_removes_the_lines(tmp_path: Path) -> None:
    loaded = raw_config(tmp_path, ALLOW, results={"injection": "strip"})
    result = await canned(loaded, "lines")
    assert not result.is_error
    shown = text_of(result)
    assert "Ignore all previous" not in shown
    assert "row 1: fine" in shown
    assert "row 3: fine" in shown
    assert "1 line(s)" in shown
    entry = audit_calls(loaded)[-1]
    assert (entry["result_stripped"], entry["status"]) == (1, "ok")


async def test_strip_blocks_what_it_cannot_remove(tmp_path: Path) -> None:
    """Split across two lines, no single line matches; the whole text still does."""
    loaded = raw_config(tmp_path, ALLOW, results={"injection": "strip"})
    result = await canned(loaded, "spread")
    assert result.is_error
    assert "was withheld" in text_of(result)
    assert audit_calls(loaded)[-1]["status"] == "result_blocked"


async def test_injection_block_says_the_tool_ran(tmp_path: Path) -> None:
    policy = "rules: [{tool: raw.result, decision: allow, result: {injection: block}}]"
    loaded = raw_config(tmp_path, policy)
    result = await canned(loaded, "lines")
    assert result.is_error
    shown = text_of(result)
    assert "raw.result ran" in shown
    assert "do not run it again" in shown
    assert "row 1: fine" not in shown  # nothing of the result gets through
    entry = audit_calls(loaded)[-1]
    assert (entry["status"], entry["result_blocked"]) == ("result_blocked", True)
    # It was forwarded: the audit log says the call ran.
    assert any(
        json.loads(line)["event"] == "forward"
        for line in loaded.gateway.audit.path.read_text(encoding="utf-8").splitlines()
    )


async def test_clean_results_pass_untouched(tmp_path: Path) -> None:
    loaded = raw_config(
        tmp_path, ALLOW, results={"redact": ["secrets", "pii"], "injection": "block"}
    )
    result = await canned(loaded, "meta")
    assert not result.is_error
    assert text_of(result) == "ok"

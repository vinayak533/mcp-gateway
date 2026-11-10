"""Phase 9: audit entries, redaction, rotation, metrics."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_gateway.audit import REDACTED, AuditError, AuditLog, Metrics, Redactor

SECRET = "sk-live-0123456789abcdefghij"  # noqa: S105 - fake


def lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_entries_are_json_lines_with_timestamp(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a" / "audit.jsonl")
    log.write("call", tool="weather.get_weather", decision="allow", duration_ms=1.5)
    log.write("call", tool="x.y", decision="deny", status="denied", empty=None)
    first, second = lines(log.path)
    assert first["event"] == "call"
    assert first["tool"] == "weather.get_weather"
    assert "ts" in first
    assert "gateway_version" in first
    assert "empty" not in second  # None fields are left out


@pytest.mark.parametrize(
    "key", ["password", "api_key", "API-KEY", "access_token", "Authorization", "client_secret"]
)
def test_secret_looking_keys_are_redacted(key: str) -> None:
    assert Redactor().value({key: "hunter2", "city": "Paris"}) == {key: REDACTED, "city": "Paris"}


@pytest.mark.parametrize(
    "value",
    [
        "Bearer abcdefghijklmnop",
        "sk-abcdefghijklmnopqrstu",
        "ghp_abcdefghijklmnopqrstuvwxyz0123",
        "AKIAABCDEFGHIJKLMNOP",
        "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefghijklmnop",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_token_shaped_values_are_redacted(value: str) -> None:
    out = Redactor().text(f"note: {value} end")
    assert value not in out
    assert REDACTED in out


def test_known_secret_values_are_redacted_anywhere() -> None:
    redactor = Redactor(secrets=[SECRET])
    out = redactor.value({"q": f"use {SECRET}", "nested": [{"x": SECRET}]})
    assert SECRET not in json.dumps(out)


def test_long_values_are_cut_with_a_hash() -> None:
    out = Redactor(max_value_chars=20).text("a" * 1000)
    assert out.startswith("a" * 20)
    assert "+980 chars" in out
    assert "sha256:" in out
    assert len(out) < 100


def test_deep_and_wide_structures_are_bounded() -> None:
    deep: object = "x"
    for _ in range(20):
        deep = {"d": deep}
    assert "nested too deep" in json.dumps(Redactor().value(deep))
    wide = Redactor().value(list(range(100)))
    assert len(wide) == 51
    many = Redactor().value({str(i): i for i in range(100)})
    assert "..." in many


def test_arguments_and_reasons_are_redacted_in_entries(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", redactor=Redactor(secrets=[SECRET]))
    log.write("call", arguments={"token": "abc", "text": f"key={SECRET}"}, error=f"failed {SECRET}")
    raw = log.path.read_text(encoding="utf-8")
    assert SECRET not in raw
    assert '"token":"***"' in raw


def test_rotation(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", max_bytes=2048, backup_count=2)
    for i in range(200):
        log.write("call", i=i, padding="x" * 50)
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2"]
    for name in files:
        assert (tmp_path / name).stat().st_size <= 2048 + 200
    newest = lines(tmp_path / "audit.jsonl")
    assert newest[-1]["i"] == 199


def test_write_failures_raise_and_mark_unhealthy(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.path.mkdir()  # a directory where the file should be: every write fails
    with pytest.raises(AuditError):
        log.write("call")
    assert not log.healthy
    assert log.try_write("call") is False


def test_metrics_snapshot() -> None:
    metrics = Metrics()
    metrics.record_call("allow", "ok", "a.*", 10.0)
    metrics.record_call("deny", "denied", "b.x", 2.0)
    metrics.record_call("deny", "denied", "b.x", 4.0)
    metrics.record_search()
    snap = metrics.snapshot()
    assert snap["calls"] == 3
    assert snap["searches"] == 1
    assert snap["decisions"] == {"allow": 1, "deny": 2}
    assert snap["denied_by_rule"] == {"b.x": 2}
    assert snap["latency"]["max_ms"] == 10.0

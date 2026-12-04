"""Audit entries, redaction, rotation, metrics."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_gateway.__main__ import main
from mcp_gateway.audit import (
    GENESIS,
    REDACTED,
    AuditError,
    AuditLog,
    Metrics,
    Redactor,
    audit_files,
    line_hash,
    verify_chain,
)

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
    files = sorted(p.name for p in tmp_path.iterdir() if p.suffix != ".lock")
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


# --------------------------------------------------------------------------- #
# Hash chain and `mcp-gateway-guard audit verify`
# --------------------------------------------------------------------------- #
def raw_lines(path: Path) -> list[bytes]:
    return path.read_bytes().split(b"\n")[:-1]


def test_each_entry_links_to_the_line_before_it(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(3):
        log.write("call", i=i)
    raw = raw_lines(log.path)
    assert raw[0].startswith(b'{"prev":"')  # first, so a cut-short line keeps its link
    entries = lines(log.path)
    assert entries[0]["prev"] == GENESIS
    assert entries[1]["prev"] == line_hash(raw[0])
    assert entries[2]["prev"] == line_hash(raw[1])
    report = verify_chain(log.path)
    assert report.ok, report.problems
    assert (report.entries, report.complete_history) == (3, True)
    assert report.last_hash == line_hash(raw[2])


@pytest.mark.parametrize(("backups", "complete"), [(20, True), (2, False)])
def test_the_chain_runs_on_across_rotation(tmp_path: Path, backups: int, complete: bool) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", max_bytes=2048, backup_count=backups)
    for i in range(100):
        log.write("call", i=i, padding="x" * 50)
    newest = lines(log.path)[0]
    assert newest["prev"] == line_hash(raw_lines(tmp_path / "audit.jsonl.1")[-1])
    report = verify_chain(log.path)
    assert report.ok, report.problems
    assert report.complete_history is complete
    if complete:
        assert report.entries == 100


def test_rotation_records_the_history_it_drops(tmp_path: Path) -> None:
    """When rotation overwrites the oldest file, the next entry names the hash it ends with."""
    log = AuditLog(tmp_path / "audit.jsonl", max_bytes=2048, backup_count=2)
    for i in range(100):
        log.write("call", i=i, padding="x" * 50)
    oldest = audit_files(log.path)[0]
    first_prev = lines(oldest)[0]["prev"]
    every = [entry for file in audit_files(log.path) for entry in lines(file)]
    assert first_prev in {e.get("history_dropped_through") for e in every}
    report = verify_chain(log.path)
    assert report.ok, report.problems
    assert report.complete_history is False


def test_removing_the_oldest_entries_is_found(tmp_path: Path) -> None:
    """Without a rotation record, a first entry that does not start the chain was cut."""
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(6):
        log.write("call", i=i)
    raw = raw_lines(log.path)
    log.path.write_bytes(b"\n".join(raw[2:]) + b"\n")
    report = verify_chain(log.path)
    assert not report.ok
    assert "oldest entries were removed" in report.problems[0]


def test_deleting_the_oldest_rotated_file_is_found(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", max_bytes=2048, backup_count=20)
    for i in range(100):
        log.write("call", i=i, padding="x" * 50)
    assert verify_chain(log.path).ok
    audit_files(log.path)[0].unlink()
    report = verify_chain(log.path)
    assert not report.ok
    assert "oldest entries were removed" in report.problems[0]


def test_a_restarted_gateway_resumes_the_chain(tmp_path: Path) -> None:
    AuditLog(tmp_path / "audit.jsonl").write("gateway.start")
    AuditLog(tmp_path / "audit.jsonl").write("gateway.start")
    assert verify_chain(tmp_path / "audit.jsonl").ok


def _tamper(path: Path, how: str) -> None:
    raw = raw_lines(path)
    if how == "edit":
        raw[2] = raw[2].replace(b'"i":2', b'"i":7')
    elif how == "delete":
        del raw[2]
    elif how == "insert":
        raw.insert(2, json.dumps({"prev": line_hash(raw[1]), "event": "fake"}).encode())
    elif how == "reorder":
        raw[2], raw[3] = raw[3], raw[2]
    path.write_bytes(b"\n".join(raw) + b"\n")


@pytest.mark.parametrize("how", ["edit", "delete", "insert", "reorder"])
def test_verify_finds_changed_removed_and_inserted_entries(tmp_path: Path, how: str) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(6):
        log.write("call", i=i)
    _tamper(log.path, how)
    report = verify_chain(log.path)
    assert not report.ok
    assert "chain broken" in report.problems[0]


def test_a_cut_off_tail_is_not_detectable(tmp_path: Path) -> None:
    """The documented limit: the entries up to the cut still form a valid chain."""
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        log.write("call", i=i)
    raw = raw_lines(log.path)
    log.path.write_bytes(b"\n".join(raw[:3]) + b"\n")
    report = verify_chain(log.path)
    assert report.ok
    assert report.last_hash != line_hash(raw[-1])  # the hash kept elsewhere would show it


def test_a_cut_off_tail_is_found_against_a_hash_noted_earlier(tmp_path: Path) -> None:
    """With the hash `verify` printed earlier, a cut through that entry is found."""
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        log.write("call", i=i)
    noted = verify_chain(log.path).last_hash
    assert noted is not None
    for i in range(5, 8):
        log.write("call", i=i)
    raw = raw_lines(log.path)
    assert verify_chain(log.path, expect=[noted]).ok  # nothing cut: the noted entry is there
    log.path.write_bytes(b"\n".join(raw[:6]) + b"\n")  # cut after the noted entry: still there
    assert verify_chain(log.path, expect=[noted]).ok
    log.path.write_bytes(b"\n".join(raw[:4]) + b"\n")  # cut through it
    report = verify_chain(log.path, expect=[noted])
    assert not report.ok
    assert "not in the log" in report.problems[0]
    assert noted[:16] in report.problems[0]


def test_a_rewritten_log_is_found_against_a_hash_noted_earlier(tmp_path: Path) -> None:
    """A fresh, self-consistent chain passes on its own but not against the old hash."""
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(4):
        log.write("call", i=i)
    noted = verify_chain(log.path).last_hash
    assert noted is not None
    log.path.unlink()
    forged = AuditLog(tmp_path / "audit.jsonl")
    for i in range(4):
        forged.write("call", i=i, status="allowed")
    assert verify_chain(log.path).ok
    assert not verify_chain(log.path, expect=[noted]).ok


def test_audit_verify_cli_checks_noted_hashes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(4):
        log.write("call", i=i)
    noted = verify_chain(log.path).last_hash
    assert noted is not None
    log.write("call", i=4)
    args = ["audit", "verify", "--audit-log", str(log.path), "--expect", noted]
    assert main(args) == 0
    assert "1 noted hash(es) found" in capsys.readouterr().out
    raw = raw_lines(log.path)
    log.path.write_bytes(b"\n".join(raw[:3]) + b"\n")
    assert main([*args, "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["expected_missing"] == [noted]
    assert main(["audit", "verify", "--audit-log", str(log.path), "--expect", "nothex"]) == 2


def test_a_line_cut_short_by_a_crash_is_ended_and_chained(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.write("call", i=0)
    cut = b'{"prev":"' + line_hash(raw_lines(log.path)[0]).encode() + b'","ts":"2026-'
    with log.path.open("ab") as fh:
        fh.write(cut)
    report = verify_chain(log.path)
    assert report.ok
    assert "incomplete last line" in report.warnings[0]
    AuditLog(log.path).write("gateway.start")
    raw = raw_lines(log.path)
    assert raw[1] == cut
    assert json.loads(raw[2])["prev"] == line_hash(cut)
    report = verify_chain(log.path)
    assert report.ok, report.problems
    assert "cut short" in report.warnings[0]


def test_entries_from_before_the_chain_are_counted_not_failed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"event":"call","i":0}\n{"event":"call","i":1}\n', encoding="utf-8")
    AuditLog(path).write("gateway.start")
    report = verify_chain(path)
    assert report.ok, report.problems
    assert (report.entries, report.unchained) == (3, 2)
    # Once the chain has started, an entry without a link is a problem.
    with path.open("a", encoding="utf-8") as fh:
        fh.write('{"event":"call","i":2}\n')
    assert not verify_chain(path).ok


WRITER = """
import sys
from pathlib import Path
from mcp_gateway.audit import AuditLog
log = AuditLog(Path(sys.argv[1]), max_bytes=4096, backup_count=100)
for i in range(50):
    log.write("call", writer=sys.argv[2], i=i, padding="x" * 40)
"""


def test_several_processes_share_one_chain(tmp_path: Path) -> None:
    """One stdio gateway per client: they all append to the same file."""
    path = tmp_path / "audit.jsonl"
    procs = [
        subprocess.Popen([sys.executable, "-c", WRITER, str(path), str(n)])  # noqa: S603
        for n in range(4)
    ]
    assert [p.wait(timeout=120) for p in procs] == [0, 0, 0, 0]
    report = verify_chain(path)
    assert report.ok, report.problems
    assert report.complete_history
    assert report.entries == 200


ROTATE_ONCE = """
import sys
from pathlib import Path
from mcp_gateway.audit import AuditLog
log = AuditLog(Path(sys.argv[1]), max_bytes=1, backup_count=3)
log.write("call", writer="other")
"""


def test_a_log_rotated_by_another_process_is_reopened(tmp_path: Path) -> None:
    """The writer keeps the log open between entries (opening it is slow on
    Windows); another gateway must still be able to rotate it, and the next entry
    goes to the new file, not the renamed one."""
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, max_bytes=1024 * 1024, backup_count=3)
    log.write("call", writer="this", i=1)
    run = [sys.executable, "-c", ROTATE_ONCE, str(path)]
    subprocess.run(run, check=True, timeout=120)  # noqa: S603
    log.write("call", writer="this", i=2)
    log.close()
    assert [e["writer"] for e in lines(path.with_name("audit.jsonl.1"))] == ["this"]
    assert [e["writer"] for e in lines(path)] == ["other", "this"]
    report = verify_chain(path)
    assert report.ok, report.problems
    assert report.entries == 3


def test_a_deleted_log_is_started_again(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.write("call", i=1)
    path.unlink()  # allowed while the writer holds it open, on Windows too
    log.write("call", i=2)
    log.close()
    assert [e["i"] for e in lines(path)] == [2]
    assert lines(path)[0]["prev"] == GENESIS


def test_audit_verify_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(4):
        log.write("call", i=i)
    assert main(["audit", "verify", "--audit-log", str(log.path)]) == 0
    assert "OK: the chain is intact" in capsys.readouterr().out
    _tamper(log.path, "edit")
    assert main(["audit", "verify", "--audit-log", str(log.path), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["problems"]
    assert main(["audit", "verify", "--audit-log", str(tmp_path / "none.jsonl")]) == 1

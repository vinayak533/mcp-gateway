"""Signed checkpoints of the audit chain (roadmap 2.4).

The chain alone cannot show the newest entries cut off, or the whole log
rewritten. A checkpoint signed after the fact can: these tests cut and rewrite
a log after a checkpoint and expect ``audit verify --checkpoints`` to fail.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcp_gateway.audit import AuditLog, verify_chain
from mcp_gateway.checkpoint import (
    FORMAT,
    KEY_ENV,
    CheckpointError,
    check_log,
    generate_key,
    read_checkpoints,
    signing_key,
    verify_key,
    write_checkpoint,
)


def write_log(
    path: Path,
    count: int,
    start: int = 0,
    *,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> None:
    log = AuditLog(path, max_bytes=max_bytes, backup_count=backup_count)
    try:
        for i in range(start, start + count):
            log.write("call", tool="t.x", n=i, padding="x" * 50)
    finally:
        log.close()


@pytest.fixture
def setup(tmp_path: Path) -> dict[str, Path]:
    logs, keys, checkpoints = tmp_path / "logs", tmp_path / "keys", tmp_path / "checkpoints"
    log = logs / "audit.jsonl"
    write_log(log, 5)
    key = keys / "audit.key"
    generate_key(key, log)
    return {"log": log, "key": key, "pub": key.with_name("audit.key.pub"), "dir": checkpoints}


def checkpoint(setup: dict[str, Path], when: datetime | None = None) -> Path:
    key = signing_key(setup["key"], setup["log"])
    return write_checkpoint(verify_chain(setup["log"]), key, setup["dir"], setup["log"], when)


def verify(setup: dict[str, Path]) -> list[str]:
    """Problems found checking the log against every checkpoint (empty: intact)."""
    public = verify_key(setup["pub"], None, setup["log"])
    return check_log(setup["log"], read_checkpoints(setup["dir"], public)).problems


# --------------------------------------------------------------------------- #
# The two attacks a chain alone misses
# --------------------------------------------------------------------------- #
def test_an_intact_log_verifies_against_its_checkpoints(setup: dict[str, Path]) -> None:
    checkpoint(setup)
    write_log(setup["log"], 3, start=5)  # entries after the checkpoint are fine
    checkpoint(setup, datetime(2030, 1, 1, tzinfo=UTC))
    assert verify(setup) == []


def test_truncating_the_log_after_a_checkpoint_is_detected(setup: dict[str, Path]) -> None:
    checkpoint(setup)
    lines = setup["log"].read_bytes().splitlines(keepends=True)
    setup["log"].write_bytes(b"".join(lines[:-2]))  # the newest two entries removed
    assert verify_chain(setup["log"]).ok  # the chain alone cannot tell
    problems = verify(setup)
    assert len(problems) == 1
    assert "cut off or the log was rewritten" in problems[0]


def test_rewriting_the_log_after_a_checkpoint_is_detected(setup: dict[str, Path]) -> None:
    checkpoint(setup)
    setup["log"].unlink()
    write_log(setup["log"], 5, start=100)  # a whole new, valid chain
    assert verify_chain(setup["log"]).ok
    problems = verify(setup)
    assert len(problems) == 1
    assert "cut off or the log was rewritten" in problems[0]


def test_cutting_back_to_an_earlier_checkpoint_is_detected(setup: dict[str, Path]) -> None:
    """Two checkpoints; the log cut to between them. The later one is gone."""
    checkpoint(setup, datetime(2030, 1, 1, tzinfo=UTC))
    keep = len(setup["log"].read_bytes().splitlines())
    write_log(setup["log"], 3, start=5)
    checkpoint(setup, datetime(2030, 1, 2, tzinfo=UTC))
    lines = setup["log"].read_bytes().splitlines(keepends=True)
    setup["log"].write_bytes(b"".join(lines[:keep]))
    problems = verify(setup)
    assert len(problems) == 1
    assert "signed 2030-01-02" in problems[0]


def test_entries_after_the_last_checkpoint_can_still_be_cut(setup: dict[str, Path]) -> None:
    """The documented limit: a checkpoint protects what it covers, nothing newer."""
    checkpoint(setup)
    write_log(setup["log"], 3, start=5)
    lines = setup["log"].read_bytes().splitlines(keepends=True)
    setup["log"].write_bytes(b"".join(lines[:-3]))
    assert verify(setup) == []


# --------------------------------------------------------------------------- #
# Rotation
# --------------------------------------------------------------------------- #
ROTATING = {"max_bytes": 2048, "backup_count": 2}


def test_a_checkpoint_rotated_away_is_fine_when_a_later_one_is_in_the_log(
    setup: dict[str, Path],
) -> None:
    write_log(setup["log"], 1, start=5, **ROTATING)
    checkpoint(setup, datetime(2030, 1, 1, tzinfo=UTC))
    write_log(setup["log"], 100, start=6, **ROTATING)  # rotates the first one away
    checkpoint(setup, datetime(2030, 1, 2, tzinfo=UTC))
    assert not verify_chain(setup["log"]).complete_history
    public = verify_key(setup["pub"], None, setup["log"])
    report = check_log(setup["log"], read_checkpoints(setup["dir"], public))
    assert report.ok, report.problems
    assert any("rotated away" in w for w in report.warnings)


def test_the_newest_checkpoint_must_be_in_the_log_even_after_rotation(
    setup: dict[str, Path],
) -> None:
    write_log(setup["log"], 1, start=5, **ROTATING)
    checkpoint(setup)
    write_log(setup["log"], 100, start=6, **ROTATING)
    problems = verify(setup)
    assert len(problems) == 1
    assert "rotated away" in problems[0]  # said as a possibility, and still a failure


def test_a_rewrite_cannot_pass_as_rotation(setup: dict[str, Path]) -> None:
    """A whole new log, with a later checkpoint missing too, fails."""
    checkpoint(setup, datetime(2030, 1, 1, tzinfo=UTC))
    write_log(setup["log"], 1, start=5)
    checkpoint(setup, datetime(2030, 1, 2, tzinfo=UTC))
    for file in setup["log"].parent.iterdir():
        file.unlink()
    write_log(setup["log"], 100, start=200, **ROTATING)
    assert len(verify(setup)) == 2


def test_with_the_whole_history_a_missing_older_checkpoint_fails(setup: dict[str, Path]) -> None:
    """Nothing was rotated away, so an older checkpoint's entry cannot be gone."""
    other_log = setup["dir"].parent / "other" / "audit.jsonl"
    write_log(other_log, 2)
    key = signing_key(setup["key"], setup["log"])
    write_checkpoint(
        verify_chain(other_log), key, setup["dir"], other_log, datetime(2030, 1, 1, tzinfo=UTC)
    )
    checkpoint(setup, datetime(2030, 1, 2, tzinfo=UTC))
    problems = verify(setup)
    assert len(problems) == 1
    assert "signed 2030-01-01" in problems[0]


# --------------------------------------------------------------------------- #
# Checkpoints cannot be forged, altered or quietly removed
# --------------------------------------------------------------------------- #
def test_an_altered_checkpoint_fails(setup: dict[str, Path]) -> None:
    path = checkpoint(setup)
    fields = json.loads(path.read_text(encoding="utf-8"))
    fields["entries"] = 999
    path.write_text(json.dumps(fields), encoding="utf-8")
    assert any("does not verify" in p for p in verify(setup))


def test_a_checkpoint_pointing_at_a_rewritten_head_needs_the_key(setup: dict[str, Path]) -> None:
    """Rewriting the log and pointing the checkpoint at its new head breaks the signature."""
    path = checkpoint(setup)
    setup["log"].unlink()
    write_log(setup["log"], 5, start=100)
    fields = json.loads(path.read_text(encoding="utf-8"))
    fields["hash"] = verify_chain(setup["log"]).last_hash
    path.write_text(json.dumps(fields), encoding="utf-8")
    assert any("does not verify" in p for p in verify(setup))


def test_a_checkpoint_signed_by_another_key_fails(setup: dict[str, Path]) -> None:
    other = Ed25519PrivateKey.generate()
    write_checkpoint(verify_chain(setup["log"]), other, setup["dir"], setup["log"])
    assert any("signed by another key" in p for p in verify(setup))


def test_a_signature_over_other_fields_fails(setup: dict[str, Path]) -> None:
    path = checkpoint(setup)
    key = signing_key(setup["key"], setup["log"])
    fields = json.loads(path.read_text(encoding="utf-8"))
    fields["signature"] = base64.b64encode(key.sign(b"something else")).decode()
    path.write_text(json.dumps(fields), encoding="utf-8")
    assert any("does not verify" in p for p in verify(setup))


def test_an_empty_or_missing_checkpoint_folder_fails(setup: dict[str, Path]) -> None:
    assert any("no checkpoint folder" in p for p in verify(setup))
    setup["dir"].mkdir()
    assert any("no checkpoints in" in p for p in verify(setup))


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        json.dumps({"format": "other"}),
        json.dumps({"format": FORMAT, "hash": "x", "entries": 1, "created": "", "signature": ""}),
        "x" * 5000,
    ],
)
def test_junk_in_the_checkpoint_folder_is_a_problem(setup: dict[str, Path], content: str) -> None:
    checkpoint(setup)
    (setup["dir"] / "junk.json").write_text(content, encoding="utf-8")
    assert any(p.startswith("checkpoint junk.json:") for p in verify(setup))


# --------------------------------------------------------------------------- #
# Keys and folders
# --------------------------------------------------------------------------- #
def test_key_and_checkpoints_are_refused_inside_the_log_folder(setup: dict[str, Path]) -> None:
    log = setup["log"]
    with pytest.raises(CheckpointError, match="inside the audit log's folder"):
        generate_key(log.parent / "k.key", log)
    with pytest.raises(CheckpointError, match="inside the audit log's folder"):
        signing_key(log.parent / "k.key", log)
    key = signing_key(setup["key"], log)
    with pytest.raises(CheckpointError, match="inside the audit log's folder"):
        write_checkpoint(verify_chain(log), key, log.parent / "cp", log)
    with pytest.raises(CheckpointError, match="inside the audit log's folder"):
        write_checkpoint(verify_chain(log), key, log.parent, log)


def test_keys_are_never_overwritten(setup: dict[str, Path]) -> None:
    with pytest.raises(CheckpointError, match="exists already"):
        generate_key(setup["key"], setup["log"])


def test_the_key_can_come_from_the_environment(
    setup: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(KEY_ENV, setup["key"].read_text(encoding="utf-8"))
    key = signing_key(None, setup["log"])
    write_checkpoint(verify_chain(setup["log"]), key, setup["dir"], setup["log"])
    assert verify(setup) == []


def test_a_missing_or_wrong_key_is_an_error(
    setup: dict[str, Path], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(KEY_ENV, raising=False)
    with pytest.raises(CheckpointError, match="no signing key"):
        signing_key(None, setup["log"])
    rsa_like = tmp_path / "other" / "not-a-key.pem"
    rsa_like.parent.mkdir()
    rsa_like.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    with pytest.raises(CheckpointError, match="not an unencrypted PEM private key"):
        signing_key(rsa_like, setup["log"])


def test_a_broken_chain_is_not_signed(setup: dict[str, Path]) -> None:
    lines = setup["log"].read_bytes().splitlines(keepends=True)
    del lines[1]
    setup["log"].write_bytes(b"".join(lines))
    with pytest.raises(CheckpointError, match="the chain is broken"):
        checkpoint(setup)


def test_a_checkpoint_is_never_overwritten(setup: dict[str, Path]) -> None:
    when = datetime(2030, 1, 1, tzinfo=UTC)
    checkpoint(setup, when)
    with pytest.raises(FileExistsError):
        checkpoint(setup, when)


def test_the_public_key_file_is_ed25519_pem(setup: dict[str, Path]) -> None:
    public = serialization.load_pem_public_key(setup["pub"].read_bytes())
    private = signing_key(setup["key"], setup["log"])
    assert public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ) == private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


# --------------------------------------------------------------------------- #
# The command line
# --------------------------------------------------------------------------- #
def cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - our own entry point
        [sys.executable, "-m", "mcp_gateway", "audit", *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_cli_checkpoint_then_verify_then_truncate(tmp_path: Path) -> None:
    log = tmp_path / "logs" / "audit.jsonl"
    write_log(log, 4)
    key, out = tmp_path / "keys" / "a.key", tmp_path / "cps"
    made = cli("keygen", "--out", str(key), "--audit-log", str(log))
    assert made.returncode == 0, made.stderr
    signed = cli("checkpoint", "--key", str(key), "--out", str(out), "--audit-log", str(log))
    assert signed.returncode == 0, signed.stderr
    assert "checkpoint written" in signed.stdout
    pub = str(key) + ".pub"
    ok = cli("verify", "--audit-log", str(log), "--checkpoints", str(out), "--public-key", pub)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "1 signed checkpoint(s) verified" in ok.stdout
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:-1]))
    cut = cli("verify", "--audit-log", str(log), "--checkpoints", str(out), "--public-key", pub)
    assert cut.returncode == 1
    assert "FAIL" in cut.stdout
    as_json = cli(
        "verify", "--audit-log", str(log), "--checkpoints", str(out), "--public-key", pub, "--json"
    )
    report = json.loads(as_json.stdout)
    assert report["ok"] is False
    assert report["checkpoints"] == 1
    [checkpoint_file] = out.glob("*.json")
    assert report["checkpoints_missing"] == [json.loads(checkpoint_file.read_text())["hash"]]


def test_cli_refuses_a_key_in_the_log_folder(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    write_log(log, 2)
    result = cli("keygen", "--out", str(tmp_path / "k.key"), "--audit-log", str(log))
    assert result.returncode != 0
    assert "inside the audit log's folder" in result.stderr

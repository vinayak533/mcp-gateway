"""Fuzz the path rule against the ways a downstream server might read a path.

The path rule checks a string; the downstream server opens a file. If the
server reads the string differently than the rule did (it decodes percent
escapes, folds Unicode, treats ``\\`` as a separator, strips trailing dots the
way Windows does, expands ``~``), a path the rule passed could land somewhere
else. So for every path the rule allows, each of those readings must still
resolve inside the allowed folder.

    pytest tests/fuzz                                  # 200 examples per test
    HYPOTHESIS_PROFILE=fuzz pytest tests/fuzz          # make fuzz: 20k per test
"""

from __future__ import annotations

import contextlib
import os
import re
import unicodedata
import urllib.parse
from collections.abc import Callable
from pathlib import Path

import pytest
from hypothesis import given, note
from hypothesis import strategies as st

from mcp_gateway.policy.models import PathRule
from mcp_gateway.policy.paths import check_path
from strategies import PATH_PIECES, SAFE_RELATIVE_PATH, hostile_path


def _strip_like_windows(path: str) -> str:
    """Win32 drops trailing dots and spaces from each name in a path. The special
    segments ``.`` and ``..`` are not names and stay as they are."""
    parts = re.split(r"([\\/]+)", path)
    return "".join(
        p if p in (".", "..") or re.fullmatch(r"[\\/]+", p) else p.rstrip(". ") for p in parts
    )


READINGS: dict[str, Callable[[str], str]] = {
    "as is": lambda p: p,
    "NFKC folded": lambda p: unicodedata.normalize("NFKC", p),
    "percent-decoded": urllib.parse.unquote,
    "decoded twice": lambda p: urllib.parse.unquote(urllib.parse.unquote(p)),
    "backslash as slash": lambda p: p.replace("\\", "/"),
    "trailing dots stripped": _strip_like_windows,
    "home expanded": os.path.expanduser,
    "leading slashes dropped": lambda p: p.lstrip("/\\"),
}


@pytest.fixture(scope="module")
def sandbox(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("fuzzpaths")
    allowed = root / "allowed"
    (allowed / "sub" / "a").mkdir(parents=True)
    (allowed / "notes.txt").write_text("x", encoding="utf-8")
    (root / "allowed-evil").mkdir()
    (root / "secret").mkdir()
    with contextlib.suppress(OSError):  # a link out of the sandbox, where the OS allows one
        (allowed / "escape").symlink_to(root / "secret", target_is_directory=True)
    return {"root": root, "allowed": allowed}


def lands_inside(reading: str, rule: PathRule, allowed: Path) -> bool:
    """Where the server would end up, by an independent route: join, resolve, compare."""
    try:
        joined = os.path.join(rule.base_dir, reading)  # noqa: PTH118 - string join, as servers do
        target = os.path.normcase(os.path.realpath(joined))
        home = os.path.normcase(os.path.realpath(allowed))
        return os.path.commonpath([target, home]) == home
    except (ValueError, OSError):
        return True  # the server could not open it either


@st.composite
def anchored(draw: st.DrawFn, sandbox: dict[str, Path]) -> str:
    """A hostile path, sometimes made absolute under the sandbox's folders."""
    path = draw(hostile_path())
    prefix = draw(st.sampled_from(["", "", "allowed", "allowed-evil", "secret", "root"]))
    if not prefix:
        return path
    base = sandbox["root"] if prefix == "root" else sandbox["root"] / prefix
    sep = draw(st.sampled_from(["/", "\\", os.sep]))
    return f"{base}{sep}{path}"


@given(data=st.data())
def test_whatever_the_rule_allows_stays_inside_for_every_reading(
    sandbox: dict[str, Path], data: st.DataObject
) -> None:
    rule = PathRule(allowed_dirs=[sandbox["allowed"]])
    path = data.draw(anchored(sandbox) | SAFE_RELATIVE_PATH | st.text(max_size=40), label="path")
    if check_path(rule, path) is not None:
        return
    for name, read in READINGS.items():
        reading = read(path)
        note(f"{name}: {reading!r}")
        assert lands_inside(reading, rule, sandbox["allowed"]), (name, path, reading)


@given(path=hostile_path())
def test_check_path_never_raises(sandbox: dict[str, Path], path: str) -> None:
    result = check_path(PathRule(allowed_dirs=[sandbox["allowed"]]), path)
    assert result is None or isinstance(result, str)


def test_the_generator_reaches_both_verdicts(sandbox: dict[str, Path]) -> None:
    """The fuzzer is only useful if some hostile paths pass (and get checked) and some fail."""
    rule = PathRule(allowed_dirs=[sandbox["allowed"]])
    verdicts = {check_path(rule, p) is None for p in ("sub/a", "a/./notes.txt", "..", *PATH_PIECES)}
    assert verdicts == {True, False}

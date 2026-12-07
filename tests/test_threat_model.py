"""docs/threat-model.md must stay true: every threat names tests, and they exist.

The table's last column says where each mitigation lives and which tests prove
it. A renamed or deleted test would otherwise leave the document claiming
coverage that is gone.
"""

from __future__ import annotations

import re
from pathlib import Path

from conftest import ROOT

TESTS = ROOT / "tests"
ROW = re.compile(r"^\| (T\d+) \|")
CODE = re.compile(r"`([^`]+)`")


def threat_rows() -> dict[str, str]:
    """Threat id -> the "where / tested by" cell of its row."""
    rows: dict[str, str] = {}
    for line in (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match:
            rows[match.group(1)] = line.rstrip().rstrip("|").rsplit("|", 1)[-1]
    return rows


def defined_tests() -> dict[str, set[str]]:
    """Test file name -> the test functions it defines."""
    found: dict[str, set[str]] = {}
    for path in TESTS.glob("test_*.py"):
        found[path.name] = set(
            re.findall(r"^(?:async )?def (test_\w+)", path.read_text("utf-8"), re.M)
        )
    return found


def test_the_table_covers_t1_to_t21() -> None:
    assert list(threat_rows()) == [f"T{n}" for n in range(1, 22)]


def test_every_threat_cites_tests_that_exist() -> None:
    defined = defined_tests()
    everything = set().union(*defined.values())
    problems: list[str] = []
    for threat, cell in threat_rows().items():
        cited = 0
        for token in CODE.findall(cell):
            file, _, name = token.rpartition("::")
            file = Path(file).name
            if name.startswith("test_") and name.endswith(".py"):  # a whole test file
                cited += 1
                if name not in defined:
                    problems.append(f"{threat}: no such test file {name}")
            elif name.startswith("test_"):
                cited += 1
                where = defined.get(file, everything) if file.startswith("test_") else everything
                if name not in where:
                    problems.append(f"{threat}: no such test {token}")
        if not cited:
            problems.append(f"{threat}: names no test")
    assert problems == []

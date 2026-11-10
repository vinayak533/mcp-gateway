"""Score how an agent used the gateway, from the audit log (Phase 12).

For every ``call`` entry it checks whether the agent followed the two-step
flow: a ``search`` earlier in the log (since the previous call) whose results
included the tool it then called. Approval round trips count once.

    python evals/agent_flow_report.py logs/audit.jsonl [--since 2026-11-09T12:00]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FlowReport:
    calls: int = 0
    searched_first: int = 0
    unknown_tool: int = 0
    statuses: Counter[str] = field(default_factory=Counter)
    off_flow: list[str] = field(default_factory=list)

    @property
    def follow_rate(self) -> float:
        return self.searched_first / self.calls if self.calls else 0.0


def analyse(entries: list[dict[str, Any]]) -> FlowReport:
    report = FlowReport()
    found: set[str] = set()
    for entry in entries:
        event = entry.get("event")
        if event == "search":
            found.update(entry.get("results") or [])
        elif event == "call":
            status = str(entry.get("status"))
            if status == "approval_pending":
                continue  # the same call comes back after the approval round
            tool = str(entry.get("tool"))
            report.calls += 1
            report.statuses[status] += 1
            if status == "not_found":
                report.unknown_tool += 1
            if tool in found:
                report.searched_first += 1
            else:
                report.off_flow.append(tool)
            found = set()
    return report


def load(path: Path, since: str | None) -> list[dict[str, Any]]:
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        if since is None or str(entry.get("ts", "")) >= since:
            entries.append(entry)
    return entries


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("audit_log", type=Path)
    parser.add_argument("--since", help="only entries at or after this ISO timestamp")
    args = parser.parse_args()
    report = analyse(load(args.audit_log, args.since))
    lines = [
        f"calls: {report.calls}",
        f"followed search -> call: {report.searched_first} ({report.follow_rate:.0%})",
        f"called an unknown tool: {report.unknown_tool}",
        "outcomes: " + ", ".join(f"{k}={v}" for k, v in sorted(report.statuses.items())),
    ]
    if report.off_flow:
        lines.append("called without a matching search first: " + ", ".join(report.off_flow))
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

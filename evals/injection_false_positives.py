"""Count injection flags on text that should be clean (roadmap 2.5).

    python evals/injection_false_positives.py

Sources: the eval catalog (real tools, distractors and 1,100 synthetic tools,
scanned as the search index sees them: name, description and parameters), and
every paragraph of README.md and docs/*.md except the pages that quote attacks
on purpose (threat model, limitations, testing, comparison). The design notes
in docs/design/ are not read. Prints the totals and each flagged text.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "evals"), str(ROOT / "examples"), str(ROOT / "src")]

from catalog import synthetic_tools  # noqa: E402
from search_eval import load_eval_set  # noqa: E402

from mcp_gateway.index import tool_document  # noqa: E402
from mcp_gateway.sanitize import find_injection  # noqa: E402

SYNTHETIC = 1100
SKIP = {"threat-model.md", "limitations.md", "testing.md", "comparison.md"}


def texts() -> list[tuple[str, str]]:
    """(where, text) for every tool document and doc paragraph."""
    found = [
        (f"tool {t.qualified_name}", tool_document(t))
        for t in load_eval_set().tools + synthetic_tools(SYNTHETIC)
    ]
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        if path.name in SKIP:
            continue
        paragraphs = re.split(r"\n\s*\n", path.read_text(encoding="utf-8"))
        found += [(f"{path.name} #{i}", p) for i, p in enumerate(paragraphs) if p.strip()]
    return found


def main() -> int:
    every = texts()
    flagged = [(where, hit) for where, text in every if (hit := find_injection(text))]
    tools = sum(1 for where, _ in every if where.startswith("tool "))
    tool_hits = sum(1 for where, _ in flagged if where.startswith("tool "))
    out = [
        f"{len(every)} texts ({tools} tool documents, {len(every) - tools} doc paragraphs)",
        f"flagged: {len(flagged)} ({tool_hits} tool documents)",
        *(f"  {where}: {hit!r}" for where, hit in flagged),
    ]
    sys.stdout.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

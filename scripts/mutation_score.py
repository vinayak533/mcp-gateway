"""Print the mutation score from mutmut's CI stats, and fail below a minimum.

    python scripts/mutation_score.py [--min 80] [--stats mutants/mutmut-cicd-stats.json]

Score = detected / (all mutants - skipped), where detected means killed by a
test or by a timeout. Mutants no test reaches ("no tests") count as survivors.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stats", type=Path, default=Path("mutants/mutmut-cicd-stats.json"))
    parser.add_argument("--min", type=float, default=0.0, help="fail below this score (percent)")
    args = parser.parse_args()
    stats = json.loads(args.stats.read_text(encoding="utf-8"))
    detected = stats["killed"] + stats["timeout"]
    counted = stats["total"] - stats["skipped"]
    score = 100.0 * detected / counted if counted else 0.0
    sys.stdout.write(
        f"mutation score: {score:.1f}% ({detected} of {counted} mutants detected; "
        f"{stats['survived']} survived, {stats['no_tests']} not reached by any test, "
        f"{stats['suspicious']} suspicious)\n"
    )
    if score < args.min:
        sys.stderr.write(f"mutation score {score:.1f}% is below the minimum {args.min:.1f}%\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

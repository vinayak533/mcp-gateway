"""Search-accuracy regression test (Phase 11) with the real, configured model.

Fails if top-3 accuracy on evals/tool_search.yaml drops below the Phase 5
target, or if the default threshold starts hiding the right tool too often.
The full report (both models, latency, memory) is `make eval-search`.
"""

from __future__ import annotations

import pytest
from search_eval import load_eval_set

from mcp_gateway.config import SearchSettings
from mcp_gateway.index import Embedder, ToolIndex

TOP3_TARGET = 0.90
TOP1_FLOOR = 0.75
VISIBLE_FLOOR = 0.90  # right tool among the default top-k AND above min_score
NEGATIVES_REJECTED_FLOOR = 0.5

pytestmark = pytest.mark.model


def test_search_accuracy_meets_target(real_embedder: Embedder) -> None:
    data = load_eval_set()
    settings = SearchSettings()
    min_score, k = settings.min_score, settings.default_limit
    index = ToolIndex(real_embedder, min_score=-1.0)
    index.rebuild(data.tools)

    top1 = top3 = visible = 0
    misses = []
    for q in data.queries:
        hits = index.search(q.text, max(k, 3)).hits
        names = [h.tool.qualified_name for h in hits]
        top1 += names[:1] == [q.expect]
        top3 += q.expect in names[:3]
        visible += any(h.tool.qualified_name == q.expect and h.score >= min_score for h in hits[:k])
        if q.expect not in names[:3]:
            misses.append((q.text, q.expect, names))
    n = len(data.queries)
    assert n >= 30
    assert top3 / n >= TOP3_TARGET, f"top-3 {top3 / n:.1%}; misses: {misses}"
    assert top1 / n >= TOP1_FLOOR, f"top-1 {top1 / n:.1%}"
    assert visible / n >= VISIBLE_FLOOR, f"only {visible / n:.1%} visible at k={k}, {min_score=}"

    rejected = sum(
        (index.search(text, 1).best_score or -1.0) < min_score for text in data.negatives
    )
    assert rejected / len(data.negatives) >= NEGATIVES_REJECTED_FLOOR


SCALE_TOOLS = 200
SCALE_TOP3_FLOOR = 0.75  # measured 82.2% (docs/search-eval.md); falls further at 1000


def test_search_accuracy_holds_up_in_a_crowded_catalog(real_embedder: Embedder) -> None:
    """The same queries among 200 tools (the eval's 35 plus synthetic SaaS tools)."""
    data = load_eval_set(size=SCALE_TOOLS)
    assert len(data.tools) == SCALE_TOOLS
    index = ToolIndex(real_embedder, min_score=-1.0)
    index.rebuild(data.tools)
    top3 = sum(
        q.expect in [h.tool.qualified_name for h in index.search(q.text, 3).hits]
        for q in data.queries
    )
    assert top3 / len(data.queries) >= SCALE_TOP3_FLOOR

"""Roadmap 2.6: what was tried to keep tool search accurate at 1,000 tools.

    python evals/search_experiments.py documents
    python evals/search_experiments.py two-stage
    python evals/search_experiments.py rerank --reranker-dir DIR

``documents`` embeds other tool documents and adds BM25 at several weights;
``two-stage`` picks the closest servers first, then the tool among theirs;
``rerank`` reorders the top k with a cross-encoder read from DIR, a local
copy of Xenova/ms-marco-MiniLM-L-6-v2 (nothing is downloaded here: see
docs/search-eval.md). Queries alternate: even positions are the dev half
(used to choose), odd ones the held-out half (reported). Prints a markdown
table to stdout. Needs the embedding models in the gateway's model cache.
"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "evals"), str(ROOT / "examples"), str(ROOT / "src")]

import numpy as np  # noqa: E402
from search_eval import EvalSet, Query, load_eval_set  # noqa: E402

from mcp_gateway.config import BGE_QUERY_INSTRUCTION, model_cache_dir  # noqa: E402
from mcp_gateway.downstream import DownstreamTool  # noqa: E402
from mcp_gateway.index import (  # noqa: E402
    MAX_DOC_CHARS,
    FastEmbedEmbedder,
    LexicalIndex,
    Vectors,
    _words,
    tool_document,
)

MODELS = ("BAAI/bge-small-en-v1.5", "BAAI/bge-base-en-v1.5")
SIZES = (35, 1000)
WEIGHTS = (0.0, 0.05, 0.1, 0.2, 0.3)
SERVERS = (1, 2, 3, 5)
TOP_K = (10, 20, 30)
TOP = 3
"""Top-3 accuracy: the expected tool among the first three."""
SPLITS = (("dev", slice(0, None, 2)), ("held-out", slice(1, None, 2)), ("all", slice(None)))
HEADER = "| tools | model | ranking | split | top-1 | top-3 | MRR | p50 / p95 ms |"


def _description(tool: DownstreamTool) -> str:
    return " ".join((tool.tool.description or "").split())


def no_parameters(tool: DownstreamTool) -> str:
    """Today's document without the parameter lines."""
    t = tool.tool
    lines = [f"{_words(tool.server)} {_words(t.name)}", t.title or "", _description(tool)]
    return "\n".join(line for line in lines if line)[:MAX_DOC_CHARS]


def sentence(tool: DownstreamTool) -> str:
    """What it does, then where, as a person would write it."""
    where = f"(tool {_words(tool.tool.name)} of the {_words(tool.server)} service)"
    return f"{_description(tool)} {where}"[:MAX_DOC_CHARS]


DOCUMENTS: dict[str, Callable[[DownstreamTool], str]] = {
    "document as today": tool_document,
    "no parameters": no_parameters,
    "sentence": sentence,
}


class Table:
    """Rows of the report: one per ranking and split."""

    def __init__(self) -> None:
        sys.stdout.write(HEADER + "\n" + "| --- " * 8 + "|\n")

    def add(
        self,
        where: tuple[int, str, str],
        queries: Sequence[Query],
        rankings: Sequence[list[str]],
        millis: Sequence[float],
    ) -> None:
        """Rows for one ranking; ``where`` is (catalog size, model, ranking)."""
        size, model, label = where
        p50 = statistics.median(millis)
        p95 = statistics.quantiles(millis, n=20)[18]
        for split, picks in SPLITS:
            ranks = [
                r.index(q.expect) + 1 if q.expect in r else None
                for q, r in zip(queries[picks], rankings[picks], strict=True)
            ]
            n = len(ranks)
            top1 = sum(r == 1 for r in ranks) / n
            top3 = sum(r is not None and r <= TOP for r in ranks) / n
            mrr = sum(1 / r for r in ranks if r) / n
            sys.stdout.write(
                f"| {size} | {model.rsplit('/', maxsplit=1)[-1]} | {label} | {split} | {top1:.1%} "
                f"| {top3:.1%} | {mrr:.3f} | {p50:.1f} / {p95:.1f} |\n"
            )
        sys.stdout.flush()


class Catalog:
    """One eval catalog embedded with one model and one kind of document."""

    def __init__(
        self,
        embedder: FastEmbedEmbedder,
        data: EvalSet,
        document: Callable[[DownstreamTool], str] = tool_document,
    ) -> None:
        self.embedder = embedder
        self.data = data
        self.names = [t.qualified_name for t in data.tools]
        self.docs = {t.qualified_name: tool_document(t) for t in data.tools}
        self.matrix: Vectors = embedder.embed_documents([document(t) for t in data.tools])
        self.keyword = LexicalIndex(min_score=0.0)
        self.keyword.rebuild(data.tools)
        self.position = {n: i for i, n in enumerate(self.names)}
        embedder.embed_queries(["warm up"])

    def cosine(self, text: str) -> tuple[Vectors, float]:
        started = time.perf_counter()
        scores = self.matrix @ self.embedder.embed_queries([text])[0]
        return scores, (time.perf_counter() - started) * 1000

    def bm25(self, text: str) -> tuple[Vectors, float]:
        """BM25 scores scaled so the best is 1."""
        started = time.perf_counter()
        scores = np.zeros(len(self.names), dtype=np.float32)
        for hit in self.keyword.search(text, len(self.names)).hits:
            scores[self.position[hit.tool.qualified_name]] = hit.score
        best = float(np.max(scores))
        if best > 0:
            scores /= best
        return scores, (time.perf_counter() - started) * 1000

    def order(self, scores: Vectors) -> list[str]:
        return [self.names[i] for i in np.argsort(-scores, kind="stable")]


def _embedder(model: str) -> FastEmbedEmbedder:
    return FastEmbedEmbedder(model, model_cache_dir(), query_prefix=BGE_QUERY_INSTRUCTION)


def documents(table: Table, models: Iterable[str], sizes: Iterable[int]) -> None:
    for model in models:
        embedder = _embedder(model)
        for name, document in DOCUMENTS.items():
            for size in sizes:
                cat = Catalog(embedder, load_eval_set(size=size), document)
                runs: dict[float, list[list[str]]] = {w: [] for w in WEIGHTS}
                took: dict[float, list[float]] = {w: [] for w in WEIGHTS}
                for q in cat.data.queries:
                    cos, t_cos = cat.cosine(q.text)
                    bm, t_bm = cat.bm25(q.text)
                    for w in WEIGHTS:
                        runs[w].append(cat.order(cos + w * bm))
                        took[w].append(t_cos + (t_bm if w else 0.0))
                for w in WEIGHTS:
                    label = f"{name}, BM25 weight {w}"
                    table.add((size, model, label), cat.data.queries, runs[w], took[w])


def two_stage(table: Table, models: Iterable[str], sizes: Iterable[int]) -> None:
    """Rank servers by their tools' mean vector, then tools within the best ``s``."""
    for model in models:
        embedder = _embedder(model)
        for size in sizes:
            cat = Catalog(embedder, load_eval_set(size=size))
            servers = sorted({t.server for t in cat.data.tools})
            member = np.array([servers.index(t.server) for t in cat.data.tools])
            centroids = np.stack(
                [cat.matrix[member == i].mean(axis=0) for i in range(len(servers))]
            )
            centroids /= np.linalg.norm(centroids, axis=1, keepdims=True)
            runs: dict[int, list[list[str]]] = {s: [] for s in (0, *SERVERS)}
            took: dict[int, list[float]] = {s: [] for s in (0, *SERVERS)}
            for q in cat.data.queries:
                started = time.perf_counter()
                qvec = embedder.embed_queries([q.text])[0]
                cos = cat.matrix @ qvec
                best = np.argsort(-(centroids @ qvec), kind="stable")
                spent = (time.perf_counter() - started) * 1000
                runs[0].append(cat.order(cos))
                took[0].append(spent)
                for s in SERVERS:
                    chosen = np.isin(member, best[:s])
                    runs[s].append(cat.order(cos + 2.0 * chosen))
                    took[s].append(spent)
            for s in (0, *SERVERS):
                label = (
                    "flat (as today)"
                    if s == 0
                    else f"two-stage, best {s} of {len(servers)} servers"
                )
                table.add((size, model, label), cat.data.queries, runs[s], took[s])


def rerank(table: Table, models: Iterable[str], sizes: Iterable[int], folder: Path) -> None:
    """Cross-encoder over the semantic top k, and over semantic + BM25 top k."""
    from fastembed.rerank.cross_encoder import TextCrossEncoder  # noqa: PLC0415 - optional

    encoder = TextCrossEncoder(
        "Xenova/ms-marco-MiniLM-L-6-v2", specific_model_path=str(folder), local_files_only=True
    )
    list(encoder.rerank("warm up", ["a b c"]))
    for model in models:
        embedder = _embedder(model)
        for size in sizes:
            cat = Catalog(embedder, load_eval_set(size=size))
            runs: dict[str, list[list[str]]] = {}
            took: dict[str, list[float]] = {}
            for q in cat.data.queries:
                cos, t_cos = cat.cosine(q.text)
                bm, t_bm = cat.bm25(q.text)
                flat, keyword = cat.order(cos), cat.order(bm)
                for k in TOP_K:
                    for label, pool, base in (
                        (f"rerank semantic top {k}", flat[:k], t_cos),
                        (
                            f"rerank semantic + BM25 top {k}",
                            [*dict.fromkeys(flat[:k] + keyword[:k])],
                            t_cos + t_bm,
                        ),
                    ):
                        started = time.perf_counter()
                        scores = list(encoder.rerank(q.text, [cat.docs[n] for n in pool]))
                        spent = base + (time.perf_counter() - started) * 1000
                        top = [pool[i] for i in np.argsort(-np.array(scores), kind="stable")]
                        runs.setdefault(label, []).append(
                            top + [n for n in flat if n not in set(pool)]
                        )
                        took.setdefault(label, []).append(spent)
            for label, ranking in runs.items():
                table.add((size, model, label), cat.data.queries, ranking, took[label])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("experiment", choices=("documents", "two-stage", "rerank"))
    parser.add_argument("--models", nargs="+", default=list(MODELS))
    parser.add_argument("--sizes", type=int, nargs="+", default=list(SIZES))
    parser.add_argument("--reranker-dir", type=Path, help="local copy of the cross-encoder")
    args = parser.parse_args(argv)
    table = Table()
    if args.experiment == "documents":
        documents(table, args.models, args.sizes)
    elif args.experiment == "two-stage":
        two_stage(table, args.models, args.sizes)
    else:
        if args.reranker_dir is None:
            parser.error("rerank needs --reranker-dir")
        rerank(table, args.models, args.sizes, args.reranker_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

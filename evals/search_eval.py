"""Evaluate tool search on evals/tool_search.yaml.

Two studies, one report:

* **Scale.** The same queries against catalogs of 50, 200 and 1000 tools (the
  eval's own 35 plus synthetic ones from ``evals/catalog.py``), for three ways
  of ranking: semantic (BGE embeddings, what the gateway uses), keyword (BM25,
  the gateway's fallback while the model loads), and a hybrid of the two by
  reciprocal rank fusion. Top-1 / top-3 accuracy, MRR and query latency.
* **Models.** On the 35-tool catalog, each BGE model with and without its
  query prefix: accuracy, how well ``min_score`` separates real requests from
  unrelated ones, model load time, index build time, latency and memory.

    python evals/search_eval.py                       # markdown to stdout
    python evals/search_eval.py --out docs/search-eval.md

Also imported by tests/test_search_accuracy.py (the regression test).
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import gc
import json
import os
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import mcp_types
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "examples"), str(ROOT / "src")]

from catalog import synthetic_tools  # noqa: E402

from mcp_gateway.config import DEFAULT_MODEL, model_cache_dir  # noqa: E402
from mcp_gateway.downstream import DownstreamTool  # noqa: E402
from mcp_gateway.index import FastEmbedEmbedder, LexicalIndex, ToolIndex  # noqa: E402

EVAL_FILE = Path(__file__).resolve().parent / "tool_search.yaml"
from mcp_gateway.config import BGE_QUERY_INSTRUCTION as BGE_INSTRUCTION  # noqa: E402

MODELS = ("BAAI/bge-small-en-v1.5", "BAAI/bge-base-en-v1.5")
SIZES = (50, 200, 1000)
RRF_K = 60  # the constant from Cormack et al. (2009); not tuned on this eval


@dataclass(frozen=True)
class Query:
    text: str
    expect: str


@dataclass(frozen=True)
class EvalSet:
    tools: list[DownstreamTool]
    queries: list[Query]
    negatives: list[str]


async def _example_tools() -> list[DownstreamTool]:
    import file_server  # noqa: PLC0415
    import sqlite_server  # noqa: PLC0415
    import weather_server  # noqa: PLC0415

    out: list[DownstreamTool] = []
    for server, module in (
        ("weather", weather_server),
        ("sqlite", sqlite_server),
        ("files", file_server),
    ):
        out.extend(DownstreamTool(server, t) for t in await module.mcp.list_tools())
    return out


def load_eval_set(path: Path = EVAL_FILE, size: int | None = None) -> EvalSet:
    """The eval's tools and queries; with ``size``, padded to that many tools with
    synthetic ones (see evals/catalog.py)."""
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    tools = anyio.run(_example_tools)
    for d in data["distractors"]:
        # An unquoted comma in a {...} entry silently splits the description into a
        # new key; refuse that instead of evaluating a truncated description.
        if set(d) != {"name", "description", "params"}:
            raise ValueError(f"malformed distractor {d['name']}: quote values with commas")
        server, name = d["name"].split(".", 1)
        schema = {"type": "object", "properties": {p: {"type": "string"} for p in d["params"]}}
        tools.append(
            DownstreamTool(
                server, mcp_types.Tool(name=name, description=d["description"], input_schema=schema)
            )
        )
    queries = [Query(q["q"], q["expect"]) for q in data["queries"]]
    names = {t.qualified_name for t in tools}
    unknown = sorted({q.expect for q in queries} - names)
    if unknown:
        raise ValueError(f"eval queries expect unknown tools: {unknown}")
    if size is not None and size > len(tools):
        tools += synthetic_tools(size - len(tools))
    return EvalSet(tools, queries, list(data["negatives"]))


def rss_mb() -> float:
    """Current resident memory of this process, in MiB (best effort, no psutil)."""
    if os.name == "nt":  # (not sys.platform: mypy would call the POSIX branch unreachable)

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.K32GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(Counters),
            ctypes.c_ulong,
        ]
        kernel32.K32GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        )
        return float(counters.WorkingSetSize) / 2**20
    statm = Path("/proc/self/statm")
    if statm.exists():
        pages = int(statm.read_text().split()[1])
        page = float(os.sysconf("SC_PAGE_SIZE"))  # type: ignore[attr-defined,unused-ignore]
        return pages * page / 2**20
    import resource  # noqa: PLC0415

    usage = resource.getrusage(resource.RUSAGE_SELF)  # type: ignore[attr-defined,unused-ignore]
    peak = float(usage.ru_maxrss)
    return peak / 2**20 if sys.platform == "darwin" else peak / 1024


@dataclass
class Report:
    model: str
    prefix: bool
    top1: float = 0.0
    top3: float = 0.0
    mrr: float = 0.0
    load_s: float = 0.0
    build_ms: float = 0.0
    query_p50_ms: float = 0.0
    query_p95_ms: float = 0.0
    memory_mb: float = 0.0
    positive_scores: list[float] = field(default_factory=list)
    negative_scores: list[float] = field(default_factory=list)
    misses: list[tuple[str, str, list[str]]] = field(default_factory=list)

    def threshold_table(self, thresholds: list[float]) -> list[tuple[float, float, float]]:
        """Rows of (threshold, share of real queries kept, share of negatives rejected)."""
        rows = []
        for t in thresholds:
            kept = sum(s >= t for s in self.positive_scores) / max(len(self.positive_scores), 1)
            rejected = sum(s < t for s in self.negative_scores) / max(len(self.negative_scores), 1)
            rows.append((t, kept, rejected))
        return rows


def evaluate(model: str, data: EvalSet, *, prefix: bool) -> Report:
    report = Report(model=model, prefix=prefix)
    gc.collect()
    before = rss_mb()
    started = time.perf_counter()
    embedder = FastEmbedEmbedder(
        model, model_cache_dir(), query_prefix=BGE_INSTRUCTION if prefix else ""
    )
    report.load_s = time.perf_counter() - started
    index = ToolIndex(embedder, min_score=-1.0)
    started = time.perf_counter()
    index.rebuild(data.tools)
    report.build_ms = (time.perf_counter() - started) * 1000
    index.search("warm up", 1)

    latencies: list[float] = []
    ranks: list[int | None] = []
    for q in data.queries:
        result = index.search(q.text, len(data.tools))
        latencies.append(result.took_ms)
        names = [h.tool.qualified_name for h in result.hits]
        rank = names.index(q.expect) + 1 if q.expect in names else None
        ranks.append(rank)
        if rank is not None:
            report.positive_scores.append(result.hits[rank - 1].score)
        if rank != 1:
            report.misses.append((q.text, q.expect, names[:3]))
    for text in data.negatives:
        result = index.search(text, 1)
        latencies.append(result.took_ms)
        report.negative_scores.append(result.best_score or -1.0)

    n = len(data.queries)
    report.top1 = sum(r == 1 for r in ranks) / n
    report.top3 = sum(r is not None and r <= 3 for r in ranks) / n  # noqa: PLR2004
    report.mrr = sum(1 / r for r in ranks if r) / n
    report.query_p50_ms = statistics.median(latencies)
    report.query_p95_ms = statistics.quantiles(latencies, n=20)[18]
    report.memory_mb = rss_mb() - before
    del index, embedder
    gc.collect()
    return report


# --------------------------------------------------------------------------- #
# Scale: 50 / 200 / 1000 tools, semantic vs keyword vs hybrid
# --------------------------------------------------------------------------- #
@dataclass
class ScaleRow:
    tools: int
    mode: str
    model: str
    top1: float
    top3: float
    mrr: float
    p50_ms: float
    p95_ms: float
    misses: list[tuple[str, str, list[str]]] = field(default_factory=list)


def rrf(rankings: list[list[str]], k: int = RRF_K) -> list[str]:
    """Reciprocal rank fusion: each list adds 1 / (k + rank) to every name it ranks."""
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, name in enumerate(ranking, 1):
            scores[name] = scores.get(name, 0.0) + 1.0 / (k + rank)
    return sorted(scores, key=lambda name: -scores[name])


def _ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000


def _row(
    data: EvalSet,
    rankings: list[list[str]],
    latencies: list[float],
    *,
    size: int,
    mode: str,
    model: str,
) -> ScaleRow:
    ranks = [
        r.index(q.expect) + 1 if q.expect in r else None
        for q, r in zip(data.queries, rankings, strict=True)
    ]
    n = len(ranks)
    return ScaleRow(
        tools=size,
        mode=mode,
        model=model,
        top1=sum(r == 1 for r in ranks) / n,
        top3=sum(r is not None and r <= 3 for r in ranks) / n,  # noqa: PLR2004
        mrr=sum(1 / r for r in ranks if r) / n,
        p50_ms=statistics.median(latencies),
        p95_ms=statistics.quantiles(latencies, n=20)[18],
        misses=[
            (q.text, q.expect, r[:3])
            for q, r, k in zip(data.queries, rankings, ranks, strict=True)
            if k != 1
        ],
    )


def evaluate_scale(model: str, sizes: tuple[int, ...]) -> list[ScaleRow]:
    """Every ranking mode at every catalog size, for one embedding model.

    Accuracy uses the full ranking. Latency is what one search costs the
    gateway: the top 5 for semantic and keyword; for the hybrid, the top 50 of
    each list, fused.
    """
    embedder = FastEmbedEmbedder(model, model_cache_dir(), query_prefix=BGE_INSTRUCTION)
    semantic = ToolIndex(embedder, min_score=-1.0)
    keyword = LexicalIndex(min_score=0.0)
    rows: list[ScaleRow] = []
    for size in sorted(sizes):  # ascending: each rebuild embeds only the new tools
        data = load_eval_set(size=size)
        semantic.rebuild(data.tools)
        keyword.rebuild(data.tools)
        semantic.search("warm up", 1)
        total = len(data.tools)
        ranked: dict[str, list[list[str]]] = {"semantic": [], "keyword": [], "hybrid": []}
        took: dict[str, list[float]] = {"semantic": [], "keyword": [], "hybrid": []}
        for q in data.queries:
            sem = [h.tool.qualified_name for h in semantic.search(q.text, total).hits]
            kw = [h.tool.qualified_name for h in keyword.search(q.text, total).hits]
            ranked["semantic"].append(sem)
            ranked["keyword"].append(kw)
            ranked["hybrid"].append(rrf([sem, kw]))

            started = time.perf_counter()
            semantic.search(q.text, 5)
            took["semantic"].append(_ms(started))
            started = time.perf_counter()
            keyword.search(q.text, 5)
            took["keyword"].append(_ms(started))
            started = time.perf_counter()
            rrf(
                [
                    [h.tool.qualified_name for h in semantic.search(q.text, 50).hits],
                    [h.tool.qualified_name for h in keyword.search(q.text, 50).hits],
                ]
            )
            took["hybrid"].append(_ms(started))
        for mode in ("semantic", "keyword", "hybrid"):
            rows.append(_row(data, ranked[mode], took[mode], size=size, mode=mode, model=model))
    return rows


def render_scale(rows: list[ScaleRow], default_model: str) -> list[str]:
    sizes = sorted({r.tools for r in rows})
    lines = [
        "## Accuracy as the catalog grows",
        "",
        f"The same {len(load_eval_set().queries)} queries against catalogs padded with synthetic "
        "tools from `evals/catalog.py`: list/get/create/update/delete/search/archive/export "
        "tools across 45 business systems (CRM, billing, CI, Kubernetes, HR, ...), none of "
        "which answers any eval query or negative. Each larger catalog contains the smaller "
        "ones. *Semantic* is the gateway's search, *keyword* its BM25 fallback, *hybrid* the "
        f"two fused by reciprocal rank fusion (k = {RRF_K}). Query latency is per search, "
        "CPU only: top 5 for semantic and keyword, top 50 of each list fused for hybrid.",
        "",
        "| tools | ranking | model | top-1 | top-3 | MRR | query p50 / p95 (ms) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for size in sizes:
        for r in rows:
            if r.tools != size or (r.mode == "keyword" and r.model != default_model):
                continue
            model = "(none)" if r.mode == "keyword" else r.model.split("/")[-1]
            lines.append(
                f"| {size} | {r.mode} | {model} | {r.top1:.1%} | {r.top3:.1%} | {r.mrr:.3f} "
                f"| {r.p50_ms:.1f} / {r.p95_ms:.1f} |"
            )
    worst = next(
        r
        for r in rows
        if r.tools == sizes[-1] and r.mode == "semantic" and r.model == default_model
    )
    lines += [
        "",
        f"Misses of the default search (semantic, {default_model.rsplit('/', maxsplit=1)[-1]}) at "
        f"{worst.tools} tools, with the three tools it ranked first:",
        "",
        *(
            f"- {text!r}: expected `{expect}`, got {', '.join(f'`{g}`' for g in got)}"
            for text, expect, got in worst.misses
        ),
        "",
    ]
    return lines


def render(reports: list[Report], data: EvalSet, scale: list[ScaleRow] | None = None) -> str:
    lines = [
        "# Tool search evaluation",
        "",
        "Generated by `python evals/search_eval.py` (`make eval-search`) from "
        f"`evals/tool_search.yaml`: {len(data.tools)} tools (10 real, "
        f"{len(data.tools) - 10} distractors), {len(data.queries)} queries with one expected "
        f"tool each, {len(data.negatives)} unrelated queries. CPU only ({sys.platform}). "
        "Accuracy at 1,000 tools, and what was tried to raise it: "
        "[search-at-scale.md](search-at-scale.md).",
        "",
    ]
    if scale:
        lines += render_scale(scale, DEFAULT_MODEL)
    lines += [
        "## Models and query prefix (35 tools)",
        "",
        "| model | BGE query prefix | top-1 | top-3 | MRR | load (s) | index build (ms) "
        "| query p50 / p95 (ms) | memory (MiB) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in reports:
        lines.append(
            f"| {r.model} | {'yes' if r.prefix else 'no'} | {r.top1:.1%} | {r.top3:.1%} "
            f"| {r.mrr:.3f} | {r.load_s:.1f} | {r.build_ms:.0f} "
            f"| {r.query_p50_ms:.1f} / {r.query_p95_ms:.1f} | {r.memory_mb:.0f} |"
        )
    lines += [
        "",
        "Memory is the growth in resident set size from loading the model and building the "
        "index, measured in a fresh process per row (so it includes ONNX Runtime itself).",
        "",
        "## Score threshold (`search.min_score`)",
        "",
        "Kept: real queries whose expected tool scores at or above the threshold. "
        "Rejected: unrelated queries whose best score is below it.",
        "",
    ]
    thresholds = [0.35, 0.4, 0.45, 0.5, 0.55, 0.6, 0.65, 0.7]
    for r in reports:
        lines += [
            f"**{r.model}**, prefix {'yes' if r.prefix else 'no'}: "
            f"real queries score {min(r.positive_scores, default=0):.3f} to "
            f"{max(r.positive_scores, default=0):.3f}, unrelated queries "
            f"{min(r.negative_scores, default=0):.3f} to {max(r.negative_scores, default=0):.3f}.",
            "",
            "| min_score | kept | rejected |",
            "| --- | --- | --- |",
            *(f"| {t:.2f} | {k:.0%} | {j:.0%} |" for t, k, j in r.threshold_table(thresholds)),
            "",
        ]
    lines += ["## Misses (expected tool not ranked first)", ""]
    for r in reports:
        lines.append(f"**{r.model}**, prefix {'yes' if r.prefix else 'no'}:")
        lines.append("")
        if not r.misses:
            lines.append("- none")
        for text, expect, got in r.misses:
            lines.append(f"- {text!r}: expected `{expect}`, got {', '.join(f'`{g}`' for g in got)}")
        lines.append("")
    return "\n".join(lines)


def _run_isolated(model: str, *, prefix: bool) -> Report:
    """Evaluate in a fresh interpreter so the memory figure covers one model only."""
    proc = subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, __file__, "--worker", model, "yes" if prefix else "no"],
        capture_output=True,
        text=True,
        check=True,
        timeout=900,
    )
    data = json.loads(proc.stdout)
    data["misses"] = [tuple(m) for m in data["misses"]]
    return Report(**data)


def _run_scale_isolated(model: str, sizes: tuple[int, ...]) -> list[ScaleRow]:
    proc = subprocess.run(  # noqa: S603 - our own script, fixed arguments
        [sys.executable, __file__, "--scale-worker", model, *map(str, sizes)],
        capture_output=True,
        text=True,
        check=True,
        timeout=1800,
    )
    rows = []
    for data in json.loads(proc.stdout):
        data["misses"] = [(t, e, list(g)) for t, e, g in data["misses"]]
        rows.append(ScaleRow(**data))
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--models", nargs="+", default=list(MODELS))
    parser.add_argument(
        "--sizes", nargs="*", type=int, default=[35, *SIZES], help="catalog sizes; none skips"
    )
    parser.add_argument("--out", type=Path, help="write the markdown report here")
    parser.add_argument("--worker", nargs=2, metavar=("MODEL", "PREFIX"), help=argparse.SUPPRESS)
    parser.add_argument("--scale-worker", nargs="+", metavar="ARG", help=argparse.SUPPRESS)
    args = parser.parse_args()
    data = load_eval_set()
    if args.worker:
        model, prefix = args.worker
        report = evaluate(model, data, prefix=prefix == "yes")
        sys.stdout.write(json.dumps(dataclasses.asdict(report)))
        return
    if args.scale_worker:
        model, *sizes = args.scale_worker
        rows = evaluate_scale(model, tuple(int(s) for s in sizes))
        sys.stdout.write(json.dumps([dataclasses.asdict(r) for r in rows]))
        return
    sizes = tuple(args.sizes)
    scale = [row for m in args.models for row in _run_scale_isolated(m, sizes)] if sizes else []
    reports = [_run_isolated(m, prefix=p) for m in args.models for p in (False, True)]
    text = render(reports, data, scale) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        sys.stderr.write(f"wrote {args.out}\n")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

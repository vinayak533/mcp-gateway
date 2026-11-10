"""Evaluate semantic tool search on evals/tool_search.yaml.

Measures top-1 / top-3 accuracy and MRR, how well ``min_score`` separates
real requests from unrelated ones, model load time, index build time, query
latency and process memory, for each model and query-prefix variant.

    python evals/search_eval.py                       # both BGE models, markdown to stdout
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

from mcp_gateway.config import model_cache_dir  # noqa: E402
from mcp_gateway.downstream import DownstreamTool  # noqa: E402
from mcp_gateway.index import FastEmbedEmbedder, ToolIndex  # noqa: E402

EVAL_FILE = Path(__file__).resolve().parent / "tool_search.yaml"
from mcp_gateway.config import BGE_QUERY_INSTRUCTION as BGE_INSTRUCTION  # noqa: E402

MODELS = ("BAAI/bge-small-en-v1.5", "BAAI/bge-base-en-v1.5")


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


def load_eval_set(path: Path = EVAL_FILE) -> EvalSet:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    tools = anyio.run(_example_tools)
    for d in data["distractors"]:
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


def render(reports: list[Report], data: EvalSet) -> str:
    lines = [
        "# Tool search evaluation",
        "",
        f"Generated by `python evals/search_eval.py` from `evals/tool_search.yaml`: "
        f"{len(data.tools)} tools (10 real, {len(data.tools) - 10} distractors), "
        f"{len(data.queries)} queries with one expected tool each, "
        f"{len(data.negatives)} unrelated queries. CPU only ({sys.platform}).",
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--models", nargs="+", default=list(MODELS))
    parser.add_argument("--out", type=Path, help="write the markdown report here")
    parser.add_argument("--worker", nargs=2, metavar=("MODEL", "PREFIX"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    data = load_eval_set()
    if args.worker:
        model, prefix = args.worker
        report = evaluate(model, data, prefix=prefix == "yes")
        sys.stdout.write(json.dumps(dataclasses.asdict(report)))
        return
    reports = [_run_isolated(m, prefix=p) for m in args.models for p in (False, True)]
    text = render(reports, data) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        sys.stderr.write(f"wrote {args.out}\n")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

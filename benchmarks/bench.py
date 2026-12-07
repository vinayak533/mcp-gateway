"""Benchmarks: cold start, index build, search latency, per-call overhead.

    python benchmarks/bench.py                         # markdown to stdout
    python benchmarks/bench.py --out docs/benchmarks.md
    python benchmarks/bench.py --quick                 # fewer repeats, no 1000-tool build

Everything runs on this machine's CPU, against the three example servers
(stdio subprocesses) and the eval's synthetic catalog (evals/catalog.py).

* **Cold start**: ``python -m mcp_gateway`` started as Claude Desktop starts it,
  until the MCP handshake completes (the gateway is ready: model loaded,
  servers connected, tools indexed), then the first search and the first call.
* **Index build**: embedding a catalog from scratch, per model and size.
* **Search**: one ``search_tools`` query, inside the gateway, p50 and p95.
* **Per-call overhead**: the same downstream call made directly on the
  gateway's own connection, and through ``call_tool`` (validation, policy,
  audit entry, result cleaning). The difference is what the gateway adds.
* **Policy check**: one ``PolicyEngine.evaluate`` per rule kind.
"""

from __future__ import annotations

import argparse
import functools
import os
import platform
import statistics
import sys
import tempfile
import time
import timeit
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import anyio
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "evals"), str(ROOT / "examples"), str(ROOT / "src")]

from mcp import Client, StdioServerParameters  # noqa: E402
from search_eval import load_eval_set  # noqa: E402

from mcp_gateway.config import (  # noqa: E402
    BGE_QUERY_INSTRUCTION,
    DEFAULT_MODEL,
    LoadedConfig,
    RuntimeSettings,
    load_gateway_config,
    load_policy_config,
    model_cache_dir,
)
from mcp_gateway.index import FastEmbedEmbedder, LexicalIndex, ToolIndex  # noqa: E402
from mcp_gateway.policy import PolicyConfig, PolicyEngine, RateLimiter  # noqa: E402
from mcp_gateway.server import CallContext, Gateway  # noqa: E402

MODELS = ("BAAI/bge-small-en-v1.5", DEFAULT_MODEL)
SIZES = (35, 200, 1000)
QUICK_SIZES = (35, 200)
BUILD_ONCE_FROM = 1000  # catalogs this large are built once, not `repeats` times
SECONDS_FROM = 10  # show builds this long in seconds, shorter ones in milliseconds


def pct(values: list[float], q: int) -> float:
    """The q-th percentile (nearest rank) of ``values``."""
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round(q / 100 * len(ordered)) - 1))]


def p50_p95(values: list[float]) -> str:
    return f"{statistics.median(values):.1f} / {pct(values, 95):.1f}"


# --------------------------------------------------------------------------- #
# A gateway over the three example servers, in a throwaway folder
# --------------------------------------------------------------------------- #
def write_config(tmp: Path) -> LoadedConfig:
    data = {
        "SQLITE_DB_PATH": str(tmp / "data" / "example.db"),
        "FILE_SERVER_ROOT": str(tmp / "files"),
    }
    os.environ.update(data)  # the example servers read these
    servers = [
        {
            "name": name,
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(ROOT / "examples" / f"{name}_server.py")],
            "cwd": str(ROOT),
            "env": data,
        }
        for name in ("weather", "sqlite", "file")
    ]
    servers[2]["name"] = "files"
    gateway = {
        "servers": servers,
        "audit": {"path": str(tmp / "audit" / "audit.jsonl")},
        "approval": {"methods": ["elicitation"], "timeout_seconds": 5},
        "policy": {"reload_seconds": 0},
    }
    config_path, policy_path = tmp / "gateway.yaml", tmp / "policies.yaml"
    config_path.write_text(yaml.safe_dump(gateway), encoding="utf-8")
    policies = (ROOT / "config" / "policies.yaml").read_text(encoding="utf-8")
    policy_path.write_text(
        policies.replace("../.cache/examples/files", (tmp / "files").as_posix()), encoding="utf-8"
    )
    return LoadedConfig(
        settings=RuntimeSettings(config=config_path, policies=policy_path),
        gateway=load_gateway_config(config_path, {}),
        policies=load_policy_config(policy_path),
    )


# --------------------------------------------------------------------------- #
# 1. Cold start
# --------------------------------------------------------------------------- #
async def cold_start_once(loaded: LoadedConfig) -> tuple[float, float, float]:
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "mcp_gateway",
            "--config",
            str(loaded.settings.config),
            "--policies",
            str(loaded.settings.policies),
        ],
        cwd=str(ROOT),
        env={**os.environ, "FASTEMBED_CACHE_PATH": str(model_cache_dir())},
    )
    started = time.perf_counter()
    async with Client(params) as client:
        ready = time.perf_counter() - started
        found = await client.call_tool("search_tools", {"query": "weather in Paris"})
        searched = time.perf_counter() - started
        result = await client.call_tool(
            "call_tool", {"tool": "weather.get_weather", "arguments": {"city": "Paris"}}
        )
        called = time.perf_counter() - started
    if found.is_error or result.is_error:
        raise RuntimeError(f"the cold-start run failed: {found} {result}")
    return ready, searched, called


def cold_start(loaded: LoadedConfig, runs: int) -> list[str]:
    anyio.run(cold_start_once, loaded)  # warm the OS file cache once, not counted
    rows = [anyio.run(cold_start_once, loaded) for _ in range(runs)]
    ready, searched, called = (sorted(r[i] for r in rows) for i in range(3))
    return [
        "## Cold start",
        "",
        f"`python -m mcp_gateway` over stdio with the three example servers (10 tools) and "
        f"{DEFAULT_MODEL.split('/')[-1]}, median of {runs} runs (after one warm-up run, so "
        "files are in the OS cache).",
        "",
        "| until | seconds |",
        "| --- | --- |",
        f"| ready: MCP handshake done (model loaded, servers connected, tools indexed) "
        f"| {statistics.median(ready):.2f} |",
        f"| first `search_tools` answered | {statistics.median(searched):.2f} |",
        f"| first `call_tool` answered | {statistics.median(called):.2f} |",
        "",
    ]


# --------------------------------------------------------------------------- #
# 2. Index build, 3. search
# --------------------------------------------------------------------------- #
def index_build(sizes: tuple[int, ...], repeats: int) -> list[str]:
    lines = [
        "## Index build",
        "",
        "Embedding a whole catalog from scratch (what happens at start-up; later "
        "changes embed only the tools that changed). Median of "
        f"{repeats} builds below 1000 tools, one build at 1000. Keyword (BM25) needs no model.",
        "",
        "| tools | " + " | ".join(m.split("/")[-1] for m in MODELS) + " | keyword |",
        "| --- |" + " --- |" * (len(MODELS) + 1),
    ]
    embedders = {
        m: FastEmbedEmbedder(m, model_cache_dir(), query_prefix=BGE_QUERY_INSTRUCTION)
        for m in MODELS
    }
    for size in sizes:
        tools = load_eval_set(size=size).tools
        cells = []
        for model in MODELS:
            times = []
            for _ in range(1 if size >= BUILD_ONCE_FROM else repeats):
                index = ToolIndex(embedders[model], min_score=-1.0)
                started = time.perf_counter()
                index.rebuild(tools)
                times.append(time.perf_counter() - started)
            median = statistics.median(times)
            cells.append(f"{median:.1f} s" if median >= SECONDS_FROM else f"{median * 1000:.0f} ms")
        lexical = []
        for _ in range(repeats):
            started = time.perf_counter()
            LexicalIndex().rebuild(tools)
            lexical.append((time.perf_counter() - started) * 1000)
        cells.append(f"{statistics.median(lexical):.0f} ms")
        lines.append(f"| {size} | " + " | ".join(cells) + " |")
    return [*lines, ""]


def search_latency(sizes: tuple[int, ...], repeats: int) -> list[str]:
    """Raw index search, with the default model, at each size."""
    embedder = FastEmbedEmbedder(
        DEFAULT_MODEL, model_cache_dir(), query_prefix=BGE_QUERY_INSTRUCTION
    )
    semantic = ToolIndex(embedder, min_score=-1.0)
    keyword = LexicalIndex()
    lines = [
        "## Search latency",
        "",
        f"One query (the {len(load_eval_set().queries)} eval queries, {repeats} times each), "
        f"top 5, in milliseconds, p50 / p95. Semantic is {DEFAULT_MODEL.split('/')[-1]}: "
        "most of its time is embedding the query, so it hardly grows with the catalog.",
        "",
        "| tools | semantic | keyword |",
        "| --- | --- | --- |",
    ]
    for size in sorted(sizes):
        data = load_eval_set(size=size)
        semantic.rebuild(data.tools)
        keyword.rebuild(data.tools)
        semantic.search("warm up", 5)
        sem: list[float] = []
        kw: list[float] = []
        for _ in range(repeats):
            for q in data.queries:
                started = time.perf_counter()
                semantic.search(q.text, 5)
                sem.append((time.perf_counter() - started) * 1000)
                started = time.perf_counter()
                keyword.search(q.text, 5)
                kw.append((time.perf_counter() - started) * 1000)
        lines.append(f"| {size} | {p50_p95(sem)} | {p50_p95(kw)} |")
    return [*lines, ""]


# --------------------------------------------------------------------------- #
# 4. Per-call overhead
# --------------------------------------------------------------------------- #
async def timed(fn: Callable[[], Awaitable[Any]], n: int) -> list[float]:
    out = []
    for _ in range(n):
        started = time.perf_counter()
        await fn()
        out.append((time.perf_counter() - started) * 1000)
    return out


async def call_overhead(loaded: LoadedConfig, n: int) -> list[str]:
    embedder = FastEmbedEmbedder(
        DEFAULT_MODEL, model_cache_dir(), query_prefix=BGE_QUERY_INSTRUCTION
    )
    weather = ("weather.get_weather", {"city": "Tokyo"})
    query = ("sqlite.run_query", {"sql": "SELECT name, city FROM customers WHERE id < 3"})
    read = ("files.read_file", {"path": "hello.txt"})
    denied = ("sqlite.run_query", {"sql": "SELECT 1; DROP TABLE notes"})
    rows: list[tuple[str, list[float], list[float]]] = []
    async with Gateway(loaded, embedder=embedder, approvers={}) as gw:
        ctx = CallContext()
        searches = await timed(lambda: gw.search_tools("run a sql query on the database"), n)
        for label, (tool, args) in (
            ("weather.get_weather (argument check)", weather),
            ("sqlite.run_query (SQL allowlist check)", query),
            ("files.read_file (path check)", read),
        ):
            await gw.call_tool(tool, args, ctx)  # warm
            direct: list[float] = []
            through: list[float] = []
            for _ in range(n):  # interleaved, so drift hits both equally
                direct += await timed(functools.partial(gw.manager.call_tool, tool, args), 1)
                through += await timed(functools.partial(gw.call_tool, tool, args, ctx), 1)
            rows.append((label, direct, through))
        refused = await timed(functools.partial(gw.call_tool, denied[0], denied[1], ctx), n)
    lines = [
        "## Per-call overhead",
        "",
        f"{n} calls each, interleaved, against the example servers over stdio, in "
        "milliseconds (p50 / p95). *Direct* is the same downstream call on the gateway's "
        "own connection; *through the gateway* adds argument validation, the policy check, "
        "the audit entry (written and flushed before the call), and result cleaning, "
        "redaction and the injection scan.",
        "",
        "| call | direct | through the gateway | added (p50) |",
        "| --- | --- | --- | --- |",
    ]
    for label, direct, through in rows:
        added = statistics.median(through) - statistics.median(direct)
        lines.append(f"| {label} | {p50_p95(direct)} | {p50_p95(through)} | {added:+.1f} |")
    lines += [
        "",
        f"A refused call (policy denial, nothing forwarded) takes {p50_p95(refused)} ms. "
        f"One `search_tools` inside the gateway (10 tools, embedding the query, filtering "
        f"by policy) takes {p50_p95(searches)} ms.",
        "",
    ]
    return lines


# --------------------------------------------------------------------------- #
# 5. Policy checks
# --------------------------------------------------------------------------- #
def policy_checks(tmp: Path) -> list[str]:
    (tmp / "files").mkdir(exist_ok=True)
    config = PolicyConfig.model_validate(
        {
            "servers": {"db": {"sql_dialect": "sqlite"}},
            "rules": [
                {"tool": "w.*", "decision": "allow"},
                {
                    "tool": "w.get",
                    "decision": "allow",
                    "arguments": {
                        "city": {"required": True, "max_length": 80, "pattern": "[A-Za-z ]+"}
                    },
                },
                {"tool": "db.q", "decision": "allow", "sql": {"argument": "sql"}},
                {
                    "tool": "db.s",
                    "decision": "allow",
                    "sql": {"argument": "sql", "mode": "allowlist"},
                },
                {
                    "tool": "f.read",
                    "decision": "allow",
                    "paths": [{"argument": "path", "allowed_dirs": [str(tmp / "files")]}],
                },
                {
                    "tool": "r.x",
                    "decision": "allow",
                    "rate_limit": {"max_calls": 10**9, "per_seconds": 60},
                },
            ],
        }
    )
    engine = PolicyEngine(config, RateLimiter())
    sql = (
        "SELECT c.name, count(*) FROM customers c "
        "JOIN orders o ON o.customer_id = c.id GROUP BY c.name"
    )
    cases = [
        ("no rule (default deny)", "x.y", {}),
        ("server wildcard", "w.other", {}),
        ("argument constraints", "w.get", {"city": "Tokyo"}),
        ("SQL, denylist mode", "db.q", {"sql": sql}),
        ("SQL, allowlist mode", "db.s", {"sql": sql}),
        ("path", "f.read", {"path": "reports/q3/summary.txt"}),
        ("rate limit", "r.x", {}),
    ]
    lines = [
        "## Policy check",
        "",
        "One `PolicyEngine.evaluate`, in microseconds (median of 5 rounds). The SQL rule "
        "parses the query with sqlglot; the path rule resolves the path on disk.",
        "",
        "| rule | microseconds |",
        "| --- | --- |",
    ]
    for label, tool, args in cases:
        number = 200 if "SQL" in label or label == "path" else 5000
        check = functools.partial(engine.evaluate, tool, args)
        rounds = timeit.repeat(check, number=number, repeat=5)
        lines.append(f"| {label} | {statistics.median(rounds) / number * 1e6:.0f} |")
    return [*lines, ""]


def machine() -> str:
    cpu = platform.processor() or platform.machine()
    return (
        f"{platform.system()} {platform.release()}, {cpu}, {os.cpu_count()} logical CPUs, "
        f"Python {platform.python_version()}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, help="write the markdown report here")
    parser.add_argument("--quick", action="store_true", help="fewer repeats, no 1000-tool build")
    args = parser.parse_args()
    os.environ.setdefault("FASTEMBED_CACHE_PATH", str(model_cache_dir()))
    sizes = QUICK_SIZES if args.quick else SIZES
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        loaded = write_config(tmp)
        lines = [
            "# Benchmarks",
            "",
            f"Generated by `python benchmarks/bench.py` (`make bench`) on {machine()}. "
            "CPU only, no GPU. Numbers move with the machine; the ratios are what to read. "
            "Accuracy at 1,000 tools, and what was tried to raise it: "
            "[search-at-scale.md](search-at-scale.md).",
            "",
            *cold_start(loaded, runs=3 if args.quick else 5),
            *index_build(sizes, repeats=2 if args.quick else 3),
            *search_latency(sizes, repeats=1 if args.quick else 3),
            *anyio.run(call_overhead, loaded, 50 if args.quick else 300),
            *policy_checks(tmp),
        ]
    text = "\n".join(lines) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8", newline="\n")
        sys.stderr.write(f"wrote {args.out}\n")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()

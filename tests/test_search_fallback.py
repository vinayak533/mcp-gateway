"""Keyword (BM25) search until the model is there, and the background download."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import anyio
import pytest

from conftest import FakeEmbedder, example_server_entries, write_config
from mcp_gateway import model_cache
from mcp_gateway.index import Embedder, LexicalIndex, ModelUnavailableError, tokenize
from mcp_gateway.server import Gateway
from test_index import TOOLS, tool


# --------------------------------------------------------------------------- #
# LexicalIndex
# --------------------------------------------------------------------------- #
def test_tokens_are_stemmed_split_and_stopped() -> None:
    assert tokenize("Show me the readFile tools for files") == ["read", "file", "tool", "file"]
    assert tokenize("run_query") == ["run", "queri"]


def test_keyword_search_ranks_by_name_and_description() -> None:
    index = LexicalIndex()
    index.rebuild(TOOLS)
    result = index.search("read a file", 3)
    assert result.hits[0].tool.qualified_name == "files.read_file"
    assert all(0 < h.score <= 1 for h in result.hits)
    assert index.search("sql query", 1).hits[0].tool.qualified_name == "sqlite.run_query"


def test_words_no_tool_has_do_not_sink_a_good_match() -> None:
    """'Paris' is an argument, not a capability; it must not push weather below the threshold."""
    index = LexicalIndex()
    index.rebuild(TOOLS)
    hits = index.search("what's the weather in Paris", 2).hits
    assert hits[0].tool.qualified_name == "weather.get_weather"


def test_keyword_search_returns_nothing_rather_than_junk() -> None:
    index = LexicalIndex()
    index.rebuild(TOOLS)
    assert index.search("translate poetry", 5).hits == []
    assert index.search("the and of", 5).hits == []  # only stop words
    assert index.search("", 5).hits == []


def test_keyword_search_honours_keep_and_limit() -> None:
    index = LexicalIndex(min_score=0.0)
    index.rebuild(TOOLS)
    hits = index.search("file", 5, keep=lambda t: t.tool.name != "read_file").hits
    assert [h.tool.qualified_name for h in hits] == ["files.write_file"]
    assert len(index.search("file disk", 1).hits) == 1


def test_rebuild_replaces_the_tools() -> None:
    index = LexicalIndex()
    index.rebuild(TOOLS)
    index.rebuild([tool("mail", "send_email", "Send an email.")], generation=7)
    assert len(index) == 1
    assert index.generation == 7
    assert index.search("read file", 3).hits == []


# --------------------------------------------------------------------------- #
# The gateway: keyword search first, semantic once the model arrives
# --------------------------------------------------------------------------- #
class Factory:
    """Stands in for FastEmbed: not cached; "downloads" when released (or fails)."""

    def __init__(self, *, fail: bool = False) -> None:
        self.calls: list[bool] = []
        self.release = threading.Event()
        self.fail = fail

    def __call__(self, allow_download: bool) -> Embedder:
        self.calls.append(allow_download)
        if not allow_download:
            raise ModelUnavailableError("not in the cache")
        self.release.wait(10)
        if self.fail:
            raise ModelUnavailableError("could not be downloaded (ConnectionError: offline)")
        return FakeEmbedder()


POLICY = "rules:\n  - {tool: weather.*, decision: allow}\n"


def weather_only(tmp_path: Path, data: dict[str, Path], allow_download: bool) -> object:
    return write_config(
        tmp_path,
        example_server_entries(data)[:1],
        POLICY,
        search={"min_score": 0.15, "query_prefix": "", "allow_download": allow_download},
    )


async def wait_for(condition: object, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():  # type: ignore[operator]
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        await anyio.sleep(0.05)


def audit_events(path: Path) -> list[str]:
    return [json.loads(line)["event"] for line in path.read_text(encoding="utf-8").splitlines()]


async def test_search_works_at_once_and_turns_semantic_when_the_model_arrives(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    loaded = weather_only(tmp_path, example_data, allow_download=True)
    factory = Factory()
    async with Gateway(loaded, embedder_factory=factory) as gateway:  # type: ignore[arg-type]
        assert gateway.search_mode == "keyword"
        found = await gateway.search_tools("weather in Paris")
        assert found.tools[0].name == "weather.get_weather"
        assert "Keyword search" in found.message
        assert gateway.status()["search"]["mode"] == "keyword"

        factory.release.set()
        await wait_for(lambda: gateway.status()["search"]["mode"] == "semantic")
        assert factory.calls == [False, True]
        found = await gateway.search_tools("weather forecast")
        assert found.tools
        assert "Keyword" not in found.message
        assert gateway.status()["search"] == {"mode": "semantic", "detail": "fake"}
    assert "search.model_ready" in audit_events(loaded.gateway.audit.path)  # type: ignore[attr-defined]


async def test_a_failed_download_keeps_keyword_search(
    tmp_path: Path, example_data: dict[str, Path], caplog: pytest.LogCaptureFixture
) -> None:
    loaded = weather_only(tmp_path, example_data, allow_download=True)
    factory = Factory(fail=True)
    factory.release.set()
    async with Gateway(loaded, embedder_factory=factory) as gateway:  # type: ignore[arg-type]
        await wait_for(lambda: "failed" in gateway.search_detail)
        assert gateway.search_mode == "keyword"
        assert (await gateway.search_tools("get weather")).tools
    assert "offline" in caplog.text
    assert "mcp-gateway-guard models download" in caplog.text
    assert "search.model_unavailable" in audit_events(loaded.gateway.audit.path)  # type: ignore[attr-defined]


async def test_no_download_when_it_is_not_allowed(
    tmp_path: Path, example_data: dict[str, Path], caplog: pytest.LogCaptureFixture
) -> None:
    loaded = weather_only(tmp_path, example_data, allow_download=False)
    factory = Factory()
    async with Gateway(loaded, embedder_factory=factory) as gateway:  # type: ignore[arg-type]
        await anyio.sleep(0.2)
        assert factory.calls == [False]  # tried the cache, never the network
        assert gateway.search_mode == "keyword"
    assert "allow_download is false" in caplog.text


async def test_a_cached_model_is_used_straight_away(
    tmp_path: Path, example_data: dict[str, Path]
) -> None:
    loaded = weather_only(tmp_path, example_data, allow_download=True)
    async with Gateway(loaded, embedder_factory=lambda _: FakeEmbedder()) as gateway:  # type: ignore[arg-type]
        assert gateway.search_mode == "semantic"


# --------------------------------------------------------------------------- #
# Progress reporting
# --------------------------------------------------------------------------- #
def test_progress_text() -> None:
    assert model_cache.format_progress(0, None) == "0 MB"
    assert model_cache.format_progress(50 * 1024**2, 100 * 1024**2) == "50% (50 of 100 MB)"
    # Never 100% before the model has actually loaded.
    assert model_cache.format_progress(120 * 1024**2, 100 * 1024**2).startswith("99%")


def test_progress_watcher_counts_what_arrived(tmp_path: Path) -> None:
    (tmp_path / "old.bin").write_bytes(b"x" * 1000)
    watcher = model_cache.ProgressWatcher(tmp_path, "no/such-model")
    assert watcher.done() == 0
    (tmp_path / "blobs").mkdir()
    (tmp_path / "blobs" / "new.incomplete").write_bytes(b"x" * 2048)
    assert watcher.done() >= 2048


async def test_daemon_thread_returns_and_raises() -> None:
    assert await model_cache.run_in_daemon_thread(lambda: 42, poll=0.01) == 42

    def boom() -> int:
        raise ModelUnavailableError("nope")

    with pytest.raises(ModelUnavailableError):
        await model_cache.run_in_daemon_thread(boom, poll=0.01)

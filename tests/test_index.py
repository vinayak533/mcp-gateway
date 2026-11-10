"""Phase 5: the tool index (with a fake embedder; the real model is in test_search_accuracy)."""

from __future__ import annotations

from typing import Any

import mcp_types
import numpy as np
import pytest

from conftest import FakeEmbedder
from mcp_gateway.downstream import DownstreamTool
from mcp_gateway.index import Embedder, ToolIndex, tool_document


def tool(server: str, name: str, description: str, **props: str) -> DownstreamTool:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {k: {"type": "string", "description": v} for k, v in props.items()},
    }
    return DownstreamTool(
        server, mcp_types.Tool(name=name, description=description, input_schema=schema)
    )


TOOLS = [
    tool("weather", "get_weather", "Current weather for a city.", city="City name"),
    tool("files", "read_file", "Read a text file from disk.", path="File path"),
    tool("files", "write_file", "Write a text file to disk.", path="File path", content="Text"),
    tool("sqlite", "run_query", "Run a SQL query against the database.", sql="SQL"),
]


class CountingEmbedder(FakeEmbedder):
    def __init__(self) -> None:
        self.documents = 0

    def embed_documents(self, texts: Any) -> Any:
        self.documents += len(texts)
        return super().embed_documents(texts)


def test_document_includes_name_description_and_parameters() -> None:
    doc = tool_document(TOOLS[2])
    assert doc.splitlines()[0] == "files write file"
    assert "Write a text file to disk." in doc
    assert "parameters: path (File path), content (Text)" in doc


def test_document_is_capped() -> None:
    long = tool("s", "t", "word " * 10_000)
    assert len(tool_document(long, max_chars=300)) == 300


def test_search_ranks_and_scores(fake_embedder: Embedder) -> None:
    index = ToolIndex(fake_embedder, min_score=0.0)
    index.rebuild(TOOLS)
    result = index.search("read a file from disk", 3)
    assert result.hits[0].tool.qualified_name == "files.read_file"
    scores = [h.score for h in result.hits]
    assert scores == sorted(scores, reverse=True)
    assert all(-1.0 <= s <= 1.0 + 1e-6 for s in scores)
    assert len(result.hits) <= 3


def test_min_score_returns_no_match_instead_of_junk(fake_embedder: Embedder) -> None:
    index = ToolIndex(fake_embedder, min_score=0.5)
    index.rebuild(TOOLS)
    result = index.search("bake a chocolate cake", 5)
    assert result.hits == []
    assert result.best_score is not None
    assert result.best_score < 0.5


def test_keep_filter_applies_before_limit(fake_embedder: Embedder) -> None:
    index = ToolIndex(fake_embedder, min_score=-1.0)
    index.rebuild(TOOLS)
    result = index.search("file", 2, keep=lambda t: t.name != "read_file")
    names = [h.tool.qualified_name for h in result.hits]
    assert "files.read_file" not in names
    assert len(names) == 2


def test_empty_index_and_empty_query(fake_embedder: Embedder) -> None:
    index = ToolIndex(fake_embedder, min_score=0.0)
    assert index.search("anything", 5).hits == []
    index.rebuild(TOOLS)
    assert index.search("   ", 5).hits == []
    assert index.search("file", 0).hits == []


def test_rebuild_is_incremental() -> None:
    embedder = CountingEmbedder()
    index = ToolIndex(embedder, min_score=0.0)
    index.rebuild(TOOLS, generation=1)
    assert embedder.documents == len(TOOLS)
    index.rebuild(TOOLS, generation=2)
    assert embedder.documents == len(TOOLS)  # nothing new to embed
    changed = [*TOOLS[:3], tool("sqlite", "run_query", "Execute SQL (changed).", sql="SQL")]
    index.rebuild(changed, generation=3)
    assert embedder.documents == len(TOOLS) + 1
    assert index.generation == 3
    assert len(index) == len(TOOLS)
    index.rebuild([], generation=4)
    assert len(index) == 0
    assert index.search("weather", 3).hits == []


def test_vectors_are_normalised(fake_embedder: Embedder) -> None:
    vectors = fake_embedder.embed_documents(["hello world", "x"])
    assert np.allclose(np.linalg.norm(vectors, axis=1), 1.0)


@pytest.mark.model
def test_real_model_query_and_document_encoders(real_embedder: Embedder) -> None:
    docs = real_embedder.embed_documents(["Read a text file from disk.", "Weather for a city."])
    query = real_embedder.embed_queries(["open hello.txt"])
    assert docs.shape[1] == query.shape[1] == 768  # bge-base
    assert np.allclose(np.linalg.norm(docs, axis=1), 1.0, atol=1e-5)
    scores = docs @ query[0]
    assert scores[0] > scores[1]

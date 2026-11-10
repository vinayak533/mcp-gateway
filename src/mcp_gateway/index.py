"""Semantic tool search with BGE embeddings (FastEmbed, ONNX, CPU).

Each tool becomes one *document*: its qualified name (with ``_`` and ``.`` read
as spaces), title, description and parameter names and descriptions. Documents
are embedded once with the passage encoder, queries with the query encoder,
both L2-normalised so a dot product is the cosine similarity. ``search``
returns the top-k tools above ``min_score``, or nothing ("no good match")
rather than junk.

The model is loaded once, from the project-local cache, and never downloaded
at runtime unless ``search.allow_download`` is set. Embedding is CPU-bound and
blocking: async callers must run :meth:`ToolIndex.rebuild` and
:meth:`ToolIndex.search` in a worker thread (``anyio.to_thread.run_sync``).

Rebuilds are incremental: a tool whose document text did not change keeps its
cached vector, so a ``tools/list_changed`` only embeds what is new.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import numpy as np
from numpy.typing import NDArray

from mcp_gateway.downstream import DownstreamTool

log = logging.getLogger(__name__)

Vectors = NDArray[np.float32]
MAX_DOC_CHARS = 2000
MAX_PARAMS = 32


class ModelUnavailableError(RuntimeError):
    """The embedding model is not in the cache and downloading is disabled."""


class Embedder(Protocol):
    """Turns text into L2-normalised vectors. Implementations must be thread-safe."""

    @property
    def name(self) -> str: ...

    def embed_documents(self, texts: Sequence[str]) -> Vectors: ...

    def embed_queries(self, texts: Sequence[str]) -> Vectors: ...


def _normalise(vectors: Vectors) -> Vectors:
    norms = np.linalg.norm(vectors, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return (vectors / norms).astype(np.float32, copy=False)


def _stack(rows: Iterable[Any], dim_hint: int = 0) -> Vectors:
    items = [np.asarray(r, dtype=np.float32) for r in rows]
    if not items:
        return np.zeros((0, dim_hint), dtype=np.float32)
    return _normalise(np.vstack(items))


def _quiet_fastembed() -> None:
    """FastEmbed logs through loguru (coloured, to stderr); our own messages say enough."""
    try:
        from loguru import logger  # noqa: PLC0415
    except ImportError:  # pragma: no cover - loguru ships with fastembed
        return
    logger.disable("fastembed")


class FastEmbedEmbedder:
    """BGE (or any FastEmbed text model) on CPU via ONNX Runtime."""

    def __init__(
        self,
        model_name: str,
        cache_dir: Path,
        *,
        query_prefix: str = "",
        allow_download: bool = False,
        threads: int | None = None,
    ) -> None:
        # Imported lazily: onnxruntime is heavy and `--check` should stay fast.
        from fastembed import TextEmbedding  # noqa: PLC0415

        _quiet_fastembed()
        self._name = model_name
        self._prefix = query_prefix
        self._lock = threading.Lock()
        started = time.perf_counter()
        try:
            self._model = TextEmbedding(
                model_name,
                cache_dir=str(cache_dir),
                threads=threads,
                local_files_only=not allow_download,
            )
        except Exception as exc:
            if allow_download:
                raise
            raise ModelUnavailableError(
                f"embedding model {model_name!r} is not in {cache_dir} "
                "(run `make models`, or set search.allow_download: true)"
            ) from exc
        log.info("search: loaded %s in %.1fs", model_name, time.perf_counter() - started)

    @property
    def name(self) -> str:
        return self._name

    def embed_documents(self, texts: Sequence[str]) -> Vectors:
        with self._lock:
            return _stack(self._model.passage_embed(list(texts)))

    def embed_queries(self, texts: Sequence[str]) -> Vectors:
        with self._lock:
            return _stack(self._model.query_embed([self._prefix + t for t in texts]))


# --------------------------------------------------------------------------- #
# Documents
# --------------------------------------------------------------------------- #
_SPLIT_NAME = re.compile(r"[._\-]+")
_WS = re.compile(r"\s+")


def _words(name: str) -> str:
    return _SPLIT_NAME.sub(" ", name).strip()


def tool_document(tool: DownstreamTool, max_chars: int = MAX_DOC_CHARS) -> str:
    """The text that represents ``tool`` in the index."""
    t = tool.tool
    lines = [f"{_words(tool.server)} {_words(t.name)}"]
    if t.title:
        lines.append(t.title)
    if t.description:
        lines.append(_WS.sub(" ", t.description).strip())
    props = t.input_schema.get("properties")
    if isinstance(props, dict) and props:
        params = []
        for pname, spec in list(props.items())[:MAX_PARAMS]:
            desc = spec.get("description") if isinstance(spec, dict) else None
            params.append(f"{_words(str(pname))} ({desc})" if desc else _words(str(pname)))
        lines.append("parameters: " + ", ".join(params))
    return "\n".join(lines)[:max_chars]


# --------------------------------------------------------------------------- #
# The index
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class SearchHit:
    tool: DownstreamTool
    score: float


@dataclass(frozen=True)
class SearchResult:
    hits: list[SearchHit]
    best_score: float | None
    """Best score over all tools, even if below the threshold (for "no good match")."""
    took_ms: float


@dataclass(frozen=True)
class _Snapshot:
    tools: tuple[DownstreamTool, ...]
    matrix: Vectors


class ToolIndex:
    def __init__(
        self, embedder: Embedder, *, min_score: float, max_doc_chars: int = MAX_DOC_CHARS
    ) -> None:
        self.embedder = embedder
        self.min_score = min_score
        self._max_doc_chars = max_doc_chars
        self._snapshot = _Snapshot((), np.zeros((0, 0), dtype=np.float32))
        self._cache: dict[str, NDArray[np.float32]] = {}
        self._rebuild_lock = threading.Lock()
        self.generation = -1
        """The source generation this index was last built from (see DownstreamManager)."""

    def __len__(self) -> int:
        return len(self._snapshot.tools)

    def rebuild(self, tools: Sequence[DownstreamTool], generation: int = 0) -> None:
        """Re-index ``tools`` (blocking; embeds only documents not seen before)."""
        with self._rebuild_lock:
            docs = [tool_document(t, self._max_doc_chars) for t in tools]
            keys = [hashlib.sha256(d.encode("utf-8")).hexdigest() for d in docs]
            missing = [(k, d) for k, d in zip(keys, docs, strict=True) if k not in self._cache]
            started = time.perf_counter()
            if missing:
                vectors = self.embedder.embed_documents([d for _, d in missing])
                for (key, _), vec in zip(missing, vectors, strict=True):
                    self._cache[key] = vec
            live = set(keys)
            for key in [k for k in self._cache if k not in live]:
                del self._cache[key]
            matrix = (
                np.vstack([self._cache[k] for k in keys])
                if keys
                else np.zeros((0, 0), dtype=np.float32)
            )
            self._snapshot = _Snapshot(tuple(tools), matrix)  # atomic swap for readers
            self.generation = generation
            log.info(
                "search: indexed %d tools (%d embedded in %.0f ms)",
                len(tools),
                len(missing),
                (time.perf_counter() - started) * 1000,
            )

    def search(
        self,
        query: str,
        limit: int,
        *,
        min_score: float | None = None,
        keep: Callable[[DownstreamTool], bool] | None = None,
    ) -> SearchResult:
        """Top ``limit`` tools for ``query`` scoring at least ``min_score`` (blocking).

        ``keep`` filters candidates before the limit is applied (the gateway uses
        it to leave out tools the policy denies outright).
        """
        started = time.perf_counter()
        snap = self._snapshot
        threshold = self.min_score if min_score is None else min_score
        if not snap.tools or not query.strip() or limit < 1:
            return SearchResult([], None, 0.0)
        qvec = self.embedder.embed_queries([query])[0]
        scores = snap.matrix @ qvec
        order = [int(i) for i in np.argsort(-scores, kind="stable")]
        if keep is not None:
            order = [i for i in order if keep(snap.tools[i])]
        hits = [
            SearchHit(snap.tools[i], float(scores[i]))
            for i in order[:limit]
            if scores[i] >= threshold
        ]
        took = (time.perf_counter() - started) * 1000
        best = float(scores[order[0]]) if order else None
        return SearchResult(hits, best, took)

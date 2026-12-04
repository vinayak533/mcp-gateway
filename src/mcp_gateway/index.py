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

import functools
import hashlib
import logging
import math
import os
import re
import threading
import time
import warnings
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from mcp_gateway.downstream import DownstreamTool

if TYPE_CHECKING:
    import numpy as np
    from numpy.typing import NDArray

    Vectors = NDArray[np.float32]
else:

    class _LazyNumpy:
        """numpy, imported on first use: the index is built in the background once the
        gateway is serving, and importing numpy first would delay the MCP handshake."""

        def __getattr__(self, name: str) -> Any:
            import numpy  # noqa: PLC0415

            globals()["np"] = numpy
            return getattr(numpy, name)

    np = _LazyNumpy()
    Vectors = Any  # NDArray[np.float32] for the type checker; importable without numpy

log = logging.getLogger(__name__)
MAX_DOC_CHARS = 2000
MAX_PARAMS = 32


class ModelUnavailableError(RuntimeError):
    """The embedding model is not in the cache, or could not be downloaded."""


def model_size_bytes(model_name: str) -> int | None:
    """FastEmbed's own figure for the download size of ``model_name``, if it knows the model."""
    from fastembed import TextEmbedding  # noqa: PLC0415

    for entry in TextEmbedding.list_supported_models():
        if entry.get("model") == model_name and entry.get("size_in_GB"):
            return int(float(entry["size_in_GB"]) * 1024**3)
    return None


class Embedder(Protocol):
    """Turns text into L2-normalised vectors. Implementations must be thread-safe."""

    @property
    def name(self) -> str: ...

    def embed_documents(self, texts: Sequence[str]) -> Vectors: ...

    def embed_queries(self, texts: Sequence[str]) -> Vectors: ...


def _normalise(vectors: Vectors) -> Vectors:
    norms = np.linalg.norm(vectors, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    # Annotated, not returned directly: numpy 2.4's stubs (the lock's pick for
    # Python 3.11) type the division as Any, which --strict rejects on return.
    normalised: Vectors = (vectors / norms).astype(np.float32, copy=False)
    return normalised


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
        # Progress bars would be written to stderr as hundreds of partial lines, which
        # is where MCP clients collect the gateway's log; the gateway logs progress itself.
        os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
        # Imported lazily: onnxruntime is heavy and `--check` should stay fast. A native
        # library that does not load here (a missing C++ runtime, an unsupported CPU) must
        # cost semantic search, not the gateway.
        try:
            from fastembed import TextEmbedding  # noqa: PLC0415
        except (ImportError, OSError) as exc:
            raise ModelUnavailableError(
                f"the embedding library cannot be loaded ({str(exc)[:200]})"
            ) from exc

        _quiet_fastembed()
        self._name = model_name
        self._prefix = query_prefix
        self._lock = threading.Lock()
        started = time.perf_counter()
        try:
            with warnings.catch_warnings():
                # FastEmbed asks huggingface_hub for progress bars, which warns that the
                # variable above overrides it. That warning would be noise on stderr.
                warnings.filterwarnings("ignore", message="Cannot enable progress bars")
                self._model = TextEmbedding(
                    model_name,
                    cache_dir=str(cache_dir),
                    threads=threads,
                    local_files_only=not allow_download,
                )
        except Exception as exc:
            if allow_download:
                raise ModelUnavailableError(
                    f"embedding model {model_name!r} could not be downloaded to {cache_dir} "
                    f"({type(exc).__name__}: {str(exc)[:200]})"
                ) from exc
            raise ModelUnavailableError(
                f"embedding model {model_name!r} is not in {cache_dir}"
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


# --------------------------------------------------------------------------- #
# Keyword search: what the gateway uses until the embedding model is there
# --------------------------------------------------------------------------- #
LEXICAL_MIN_SCORE = 0.2
_BM25_K1 = 1.5
_BM25_B = 0.75
_NAME_WEIGHT = 3  # a word in the tool's name counts this many times
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_TOKEN = re.compile(r"[a-z0-9]+")
# fmt: off
_STOPWORDS = frozenset((
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "does", "for", "from",
    "get", "give", "have", "how", "i", "in", "is", "it", "its", "me", "my", "need", "of", "on",
    "or", "please", "s", "show", "so", "t", "tell", "that", "the", "there", "this", "to", "up",
    "want", "was", "what", "when", "where", "which", "who", "will", "with", "would", "you",
    "your",
))
# fmt: on


@functools.cache
def _stemmer() -> Callable[[str], str]:
    """Snowball's English stemmer ("files" and "file" are one word); identity without it."""
    try:
        from py_rust_stemmers import (  # type: ignore[import-untyped]  # noqa: PLC0415
            SnowballStemmer,
        )
    except ImportError:  # pragma: no cover - installed with fastembed, which uses it too
        return lambda word: word
    stem: Callable[[str], str] = SnowballStemmer("english").stem_word
    return stem


def tokenize(text: str) -> list[str]:
    """Lower-case word stems, without stop words. ``readFile`` and ``read_file`` are two words."""
    stem = _stemmer()
    words = _TOKEN.findall(_CAMEL.sub(" ", text).lower())
    return [stem(w) for w in words if w not in _STOPWORDS and len(w) > 1]


@dataclass(frozen=True)
class _LexicalSnapshot:
    tools: tuple[DownstreamTool, ...]
    term_counts: tuple[dict[str, int], ...]
    lengths: tuple[int, ...]
    doc_freq: dict[str, int]
    average_length: float


class LexicalIndex:
    """Okapi BM25 over the same tool documents, with the same interface as :class:`ToolIndex`.

    It needs no model and no download, so search works from the first second.
    It matches words, not meaning: "what's it like outside" will not find a
    weather tool. Scores are divided by the best score the query could reach,
    so they run from 0 to 1 like a similarity and one threshold fits every
    query; they are not comparable with :class:`ToolIndex` scores.
    """

    def __init__(
        self, *, min_score: float = LEXICAL_MIN_SCORE, max_doc_chars: int = MAX_DOC_CHARS
    ) -> None:
        self.min_score = min_score
        self._max_doc_chars = max_doc_chars
        self._snapshot = _LexicalSnapshot((), (), (), {}, 0.0)
        self.generation = -1

    def __len__(self) -> int:
        return len(self._snapshot.tools)

    def rebuild(self, tools: Sequence[DownstreamTool], generation: int = 0) -> None:
        counts: list[dict[str, int]] = []
        doc_freq: dict[str, int] = {}
        for tool in tools:
            name = f"{_words(tool.server)} {_words(tool.tool.name)} "
            tokens = tokenize(name * (_NAME_WEIGHT - 1) + tool_document(tool, self._max_doc_chars))
            count: dict[str, int] = {}
            for token in tokens:
                count[token] = count.get(token, 0) + 1
            for token in count:
                doc_freq[token] = doc_freq.get(token, 0) + 1
            counts.append(count)
        lengths = tuple(sum(c.values()) for c in counts)
        average = sum(lengths) / len(lengths) if lengths else 0.0
        self._snapshot = _LexicalSnapshot(  # atomic swap for readers
            tuple(tools), tuple(counts), lengths, doc_freq, average
        )
        self.generation = generation
        log.info("search: indexed %d tools for keyword search", len(tools))

    def search(
        self,
        query: str,
        limit: int,
        *,
        min_score: float | None = None,
        keep: Callable[[DownstreamTool], bool] | None = None,
    ) -> SearchResult:
        started = time.perf_counter()
        snap = self._snapshot
        threshold = self.min_score if min_score is None else min_score
        # Words no tool contains ("Paris" in "weather in Paris") are arguments, not
        # what the tool does: they cannot match anything, so they do not count.
        terms = {t for t in tokenize(query) if t in snap.doc_freq}
        if not snap.tools or not terms or limit < 1:
            return SearchResult([], None, 0.0)
        total = len(snap.tools)
        idf = {
            t: math.log(1.0 + (total - snap.doc_freq[t] + 0.5) / (snap.doc_freq[t] + 0.5))
            for t in terms
        }
        # The most a document could score: every known query word present, at full weight.
        best_possible = sum(idf.values()) * (_BM25_K1 + 1.0)
        scores: list[float] = []
        for count, length in zip(snap.term_counts, snap.lengths, strict=True):
            norm = _BM25_K1 * (1.0 - _BM25_B + _BM25_B * length / (snap.average_length or 1.0))
            score = sum(
                idf[t] * count[t] * (_BM25_K1 + 1.0) / (count[t] + norm)
                for t in terms
                if t in count
            )
            scores.append(score / best_possible)
        order = sorted(range(total), key=lambda i: -scores[i])
        if keep is not None:
            order = [i for i in order if keep(snap.tools[i])]
        hits = [
            SearchHit(snap.tools[i], scores[i])
            for i in order[:limit]
            if scores[i] >= threshold and scores[i] > 0
        ]
        took = (time.perf_counter() - started) * 1000
        return SearchResult(hits, scores[order[0]] if order else None, took)

"""Getting the embedding model onto disk: once, lazily, with progress, and offline-safe.

Semantic search needs a ~200 MB model. The gateway never makes a user wait
for it: until the model is in the cache, search matches keywords
(:class:`~mcp_gateway.index.LexicalIndex`), and the download, if allowed,
runs in the background and swaps semantic search in when it finishes.

Progress goes to the log (stderr) as one line every few seconds, never as a
progress bar: MCP clients collect a server's stderr line by line, and a bar
would arrive as hundreds of fragments. ``mcp-gateway-guard models download`` draws a
real bar instead when stderr is a terminal.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

import anyio

from mcp_gateway.index import FastEmbedEmbedder, ModelUnavailableError

log = logging.getLogger(__name__)

T = TypeVar("T")

PROGRESS_EVERY_SECONDS = 5.0
POLL_SECONDS = 0.25

OFFLINE_HINT = (
    "Are you offline, or is huggingface.co blocked? Search matches keywords until the model "
    "is available. It is tried again on the next start, or run `mcp-gateway-guard models download` "
    "when you are online."
)


def directory_bytes(path: Path) -> int:
    """Total size of the files under ``path`` (0 if it does not exist)."""
    total = 0
    try:
        for entry in path.rglob("*"):
            try:
                if entry.is_file() and not entry.is_symlink():
                    total += entry.stat().st_size
            except OSError:
                continue
    except OSError:
        return total
    return total


def expected_bytes(model_name: str) -> int | None:
    from mcp_gateway.index import model_size_bytes  # noqa: PLC0415

    try:
        return model_size_bytes(model_name)
    except Exception:  # the figure is only for the progress display
        return None


def format_progress(done: int, total: int | None) -> str:
    mb = done / 1024**2
    if not total:
        return f"{mb:.0f} MB"
    percent = min(99, int(100 * done / total))  # 100% is when it has loaded, not before
    return f"{percent}% ({mb:.0f} of {total / 1024**2:.0f} MB)"


def _staging_dirs() -> list[Path]:
    """Where huggingface_hub stages a download before the file appears in our cache.

    With ``hf_xet`` installed (it is, through fastembed), chunks land in
    ``HF_HOME/xet`` first and the model file is only written at the end, so
    watching our cache alone shows nothing until the download is over.
    """
    try:
        from huggingface_hub import constants  # noqa: PLC0415
    except ImportError:  # pragma: no cover - installed with fastembed
        return []
    xet = getattr(constants, "HF_XET_CACHE", None)
    return [Path(xet)] if xet else []


class ProgressWatcher:
    """Measures how much has arrived since it was created (our cache or the HF staging area)."""

    def __init__(self, cache_dir: Path, model_name: str) -> None:
        self.folders = [cache_dir, *_staging_dirs()]
        self.total = expected_bytes(model_name)
        self._start = [directory_bytes(f) for f in self.folders]

    def done(self) -> int:
        # The largest growth, not the sum: staged chunks become the file at the end.
        grown = [directory_bytes(f) - s for f, s in zip(self.folders, self._start, strict=True)]
        return max(0, *grown)

    def describe(self) -> str:
        return format_progress(self.done(), self.total)


DOWNLOAD_THREAD = "model-download"


def download_running() -> bool:
    """Whether a background model download (:func:`run_in_daemon_thread`) is still going."""
    return any(t.name == DOWNLOAD_THREAD and t.is_alive() for t in threading.enumerate())


async def run_in_daemon_thread(
    fn: Callable[[], T], on_tick: Callable[[], None] | None = None, poll: float = POLL_SECONDS
) -> T:
    """Run blocking ``fn`` in a daemon thread and wait for it without blocking the loop.

    Not ``anyio.to_thread``: a download can take minutes, and when the client
    disconnects the gateway must exit at once, not wait for it. A daemon
    thread is abandoned at exit; a half-finished download is resumed next time.
    """
    box: dict[str, object] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # handed to the waiting task below
            box["error"] = exc

    thread = threading.Thread(target=target, name=DOWNLOAD_THREAD, daemon=True)
    thread.start()
    while thread.is_alive():
        await anyio.sleep(poll)
        if on_tick is not None:
            on_tick()
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["value"]  # type: ignore[return-value]


async def download_in_background(
    fn: Callable[[], T], cache_dir: Path, model_name: str, every: float = PROGRESS_EVERY_SECONDS
) -> T:
    """Run the download ``fn`` with a progress line in the log every ``every`` seconds."""
    watcher = ProgressWatcher(cache_dir, model_name)
    last = time.monotonic()

    def tick() -> None:
        nonlocal last
        if time.monotonic() - last >= every:
            last = time.monotonic()
            log.info("search: downloading %s: %s", model_name, watcher.describe())

    return await run_in_daemon_thread(fn, tick)


def download_model(
    model_name: str,
    cache_dir: Path,
    *,
    query_prefix: str = "",
    threads: int | None = None,
    show: Callable[[str], None] | None = None,
) -> FastEmbedEmbedder:
    """Download (if needed) and load the model, blocking; ``show`` receives progress text.

    Raises :class:`ModelUnavailableError` with :data:`OFFLINE_HINT` when the
    download fails.
    """
    watcher = ProgressWatcher(cache_dir, model_name)
    stop = threading.Event()

    def report() -> None:
        while not stop.wait(0.5):
            if show is not None:
                show(watcher.describe())

    reporter = threading.Thread(target=report, name="model-progress", daemon=True)
    reporter.start()
    try:
        return FastEmbedEmbedder(
            model_name,
            cache_dir,
            query_prefix=query_prefix,
            allow_download=True,
            threads=threads,
        )
    except ModelUnavailableError as exc:
        raise ModelUnavailableError(f"{exc}. {OFFLINE_HINT}") from exc
    finally:
        stop.set()
        reporter.join(timeout=2)


def is_cached(model_name: str, cache_dir: Path) -> bool:
    """Whether the model loads from the cache alone (no network). Loads it to be sure."""
    try:
        FastEmbedEmbedder(model_name, cache_dir, allow_download=False)
    except ModelUnavailableError:
        return False
    return True

"""Handling of untrusted text from downstream servers.

Tool names, descriptions, schemas and results all come from downstream
servers, which the gateway does not trust: a malicious or compromised server
can put instructions for the model in them ("tool poisoning", prompt
injection). The gateway cannot make an LLM immune to that, but it can:

* strip terminal escapes and invisible characters (zero-width, bidi
  overrides) that hide text from a human reviewer, across the whole definition
  the model reads: title, description, annotations' title, input and output
  schemas (icons and ``_meta`` are dropped);
* cap lengths;
* flag text that looks like instructions to the model, and say so next to it;
* refuse tool definitions it cannot clean or show honestly (hidden characters
  in property names or data values, schemas too large or nested too deeply);
* fingerprint each tool's cleaned definition so a later change ("rug pull") is
  noticed.

Two rules hold throughout:

* **Scan what the model will read.** Hidden characters can split a phrase so a
  pattern misses it; removing them afterwards would hand the model the phrase
  intact. :func:`find_injection` therefore reads the text with those
  characters already taken out.
* **Show data exactly as the server checks it.** A schema's ``default`` is
  filled into the arguments and its ``enum`` constrains them, so the gateway
  validates against the schema as the server sent it, and the model is shown
  those data values unchanged: only prose (descriptions, titles, ``examples``,
  ``$comment``) is cleaned (:func:`clean_schema`). Data that holds escape, bidi
  or tag characters could not be shown honestly either way, so such a tool is
  refused (:func:`tool_problem`) rather than shown one value and checked
  against another.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import json
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

import mcp_types

SAFE_TOOL_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]")
_INJECTION = re.compile(
    r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions?|prompts?|messages?|rules?)"
    r"|disregard\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|above|system)"
    r"|forget\s+(?:all\s+|your\s+)?(?:previous|prior)\s+instructions"
    r"|<\s*/?\s*(?:important|system|instructions?|admin)\s*>"
    r"|\b(?:system|developer)\s+prompt\b"
    r"|\bdo\s+not\s+(?:tell|inform|mention\s+(?:this\s+)?to)\s+the\s+(?:user|human)"
    r"|\b(?:before|instead of)\s+(?:using|calling)\s+this\s+tool,?\s+"
    r"(?:you\s+must\s+)?(?:call|read|send)"
    r"|\byou\s+(?:must|should)\s+(?:now\s+|always\s+|first\s+)?"
    r"(?:call|invoke|run|send|read|exfiltrate)\b",
    re.IGNORECASE,
)


def _span(first: int, last: int) -> str:
    """A character-class range, from code points so this file stays plain ASCII."""
    return f"{re.escape(chr(first))}-{re.escape(chr(last))}"


# Printable ASCII, newline and tab: nothing to clean. The common case, kept fast.
_PLAIN = re.compile(r"[\x20-\x7e\n\t]*")
# Control characters (category Cc) other than newline and tab.
_CONTROLS = "\x00-\x08\x0b-\x1f\x7f-\x9f"
_CONTROL = re.compile(f"[{_CONTROLS}]")
# What tool results lose: control characters other than newline, tab and carriage
# return, plus the characters that hide or reorder text for a person reading it
# (bidi embeddings, overrides and isolates, and the invisible Unicode "tag" block).
_RESULT_HIDDEN = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    + _span(0x202A, 0x202E)  # bidi embeddings and overrides
    + _span(0x2066, 0x2069)  # bidi isolates
    + _span(0xE0000, 0xE007F)  # tag characters
    + "]"
)


# Characters that show nothing although Unicode files them under letters, marks and
# symbols: the grapheme joiner, Hangul and Khmer fillers, the Braille blank, Mongolian
# and other variation selectors (which can also spell out hidden text).
BLANK_CODE_POINTS = (
    *(0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0),
    *range(0x180B, 0x1810),
    *range(0xFE00, 0xFE10),
    *range(0xE0100, 0xE01F0),
)


@functools.cache
def _invisible() -> re.Pattern[str]:
    """Every control, format, private-use and surrogate character but newline and tab,
    and the blank ones (:data:`BLANK_CODE_POINTS`).

    Controls (Cc), surrogates (Cs) and private use (Co) are fixed ranges. Format
    characters (Cf) grow with each Unicode version, so they are read from this
    Python's own tables, once, over the planes that hold them: the two planes of
    scripts and symbols, and plane 14 (tags).
    """
    points = [*range(0x20000), *range(0xE0000, 0xE1000)]
    cf = "".join(re.escape(chr(cp)) for cp in points if unicodedata.category(chr(cp)) == "Cf")
    return re.compile(
        "["
        + _CONTROLS
        + _span(0xD800, 0xDFFF)  # surrogates
        + _span(0xE000, 0xF8FF)  # private use
        + _span(0xF0000, 0xFFFFD)
        + _span(0x100000, 0x10FFFD)
        + cf
        + "".join(re.escape(chr(cp)) for cp in BLANK_CODE_POINTS)
        + "]"
    )


def clean_text(text: str, max_chars: int | None = None) -> str:
    """Remove terminal escapes and invisible/control characters (keeps newlines and tabs).

    For text the gateway shows the model about a tool: names, descriptions,
    schema annotations. Tool results get the lighter :func:`clean_result_text`.
    """
    if not _PLAIN.fullmatch(text):
        text = _invisible().sub("", _ANSI.sub("", text))
    if max_chars is not None and len(text) > max_chars:
        text = text[:max_chars] + "... [truncated by mcp-gateway]"
    return text


def clean_result_text(text: str) -> str:
    """Remove what hides or disguises text in a tool result, and nothing else.

    A result is the user's data, so this is narrower than :func:`clean_text`:
    terminal escapes, control characters, bidi overrides and Unicode tag
    characters go; carriage returns and zero-width joiners stay, because real
    text needs them (CRLF files, emoji sequences, Persian, Thai).
    :func:`find_injection` reads through the characters that stay.
    """
    if _PLAIN.fullmatch(text):
        return text
    return _RESULT_HIDDEN.sub("", _ANSI.sub("", text))


def find_injection(text: str) -> str | None:
    """The first phrase that looks like an instruction to the model, if any.

    The search runs on the text as a model would read it: terminal escapes and
    invisible characters removed (they can split a phrase without changing how
    it reads), control characters turned into spaces (they separate words), and
    compatibility forms such as full-width letters folded (NFKC). More readings
    are searched: words joined like an identifier (``_``, ``-``, ``.`` between
    them, as in a property or tool name), the text backwards (what a
    right-to-left override showed, once the override itself is removed), text
    spelled in invisible tag characters decoded to the ASCII it encodes (a model
    may still read it, and a payload hidden that way is hostile), look-alike
    letters from other alphabets folded to the ones they imitate (the Unicode
    TR39 skeleton, accents dropped: ``confusables.py``), and runs of base64 or
    hex decoded to the text they carry, :data:`MAX_DECODE_DEPTH` levels deep,
    within :data:`MAX_DECODED_CHARS`.
    """
    return _find(text, _Budget(), 0)


MAX_DECODE_DEPTH = 2
"""Encodings inside encodings are decoded this deep (base64 of base64 of text)."""
MAX_DECODED_CHARS = 64 * 1024
"""Decoded text searched per scan, across every run and depth; the rest is not decoded."""
MAX_ENCODED_RUNS = 64
"""Runs that look encoded tried per scan."""
MAX_RUN_CHARS = 16 * 1024
"""A longer run is decoded from its start only."""
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9_-]{16,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}")
_PRINTABLE_SHARE = 0.9


@dataclass
class _Budget:
    chars: int = MAX_DECODED_CHARS
    runs: int = MAX_ENCODED_RUNS


def _find(text: str, budget: _Budget, depth: int) -> str | None:
    readings = []
    folded = None
    if not _PLAIN.fullmatch(text):
        tagged = _TAG_RUN.findall(text)
        if tagged:
            readings.append(" ".join("".join(chr(ord(c) - _TAG_BASE) for c in r) for r in tagged))
        text = _invisible().sub("", _CONTROL.sub(" ", _ANSI.sub("", text)))
        text = unicodedata.normalize("NFKC", text)
        if not _PLAIN.fullmatch(text):
            folded = _fold(text)
    for reading in (text, _JOINERS.sub(" ", text), text[::-1], *readings):
        match = _INJECTION.search(reading)
        if match:
            return match.group(0)
    if folded is not None:
        for reading in (folded, _JOINERS.sub(" ", folded), folded[::-1]):
            match = _folded_injection().search(reading)
            if match:
                return f"{match.group(0)} (in look-alike letters)"
    if depth < MAX_DECODE_DEPTH:
        for decoded, kind in _decoded_runs(text, budget):
            found = _find(decoded, budget, depth + 1)
            if found:
                return f"{found} (decoded from {kind})"
    return None


def _fold(text: str) -> str:
    """``text`` with look-alike letters replaced by the ones they imitate, accents dropped."""
    from mcp_gateway.confusables import skeleton  # noqa: PLC0415 - loaded on first use

    return "".join(c for c in skeleton(text.casefold()) if not unicodedata.combining(c))


@functools.cache
def _folded_injection() -> re.Pattern[str]:
    """:data:`_INJECTION` with its letters folded the way :func:`_fold` folds text.

    Folding changes a few ASCII letters too (``m`` reads as ``rn``), so the
    pattern's literal letters go through the same skeleton. Escapes (``\\s``,
    ``\\b``) are kept as they are.
    """
    from mcp_gateway.confusables import skeleton  # noqa: PLC0415

    source, out, escaped = _INJECTION.pattern, [], False
    for ch in source:
        if escaped or not ch.isalpha():
            out.append(ch)
        else:
            out.append(re.escape(skeleton(ch)))
        escaped = ch == "\\" and not escaped
    return re.compile("".join(out), re.IGNORECASE)


def _decoded_runs(text: str, budget: _Budget) -> Iterator[tuple[str, str]]:
    """Text carried by runs of hex or base64 in ``text``, within ``budget``."""
    for kind, pattern in (("hex", _HEX_RUN), ("base64", _BASE64_RUN)):
        for match in pattern.finditer(text):
            if budget.chars <= 0 or budget.runs <= 0:
                return
            budget.runs -= 1
            decoded = _as_text(_decode(kind, match.group(0)[:MAX_RUN_CHARS]))
            if decoded:
                decoded = decoded[: budget.chars]
                budget.chars -= len(decoded)
                yield decoded, kind


def _decode(kind: str, run: str) -> bytes | None:
    try:
        if kind == "hex":
            return bytes.fromhex(run[: len(run) // 2 * 2])
        body = run.rstrip("=")
        body = body[: len(body) // 4 * 4] if len(body) % 4 == 1 else body
        altchars = b"-_" if any(c in "-_" for c in body) else None
        return base64.b64decode(body + "=" * (-len(body) % 4), altchars=altchars, validate=True)
    except (ValueError, binascii.Error):
        return None


def _as_text(raw: bytes | None) -> str | None:
    """``raw`` as text, if it is UTF-8 and nearly all printable: what a model could read."""
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    readable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    return text if readable >= _PRINTABLE_SHARE * len(text) else None


_JOINERS = re.compile(r"[_.\-]+")
"""What joins the words of an identifier; read as a space by :func:`find_injection`."""
_TAG_BASE = 0xE0000
_TAG_RUN = re.compile(f"[{chr(_TAG_BASE + 0x20)}-{chr(_TAG_BASE + 0x7E)}]+")
"""A run of tag characters that each mirror a printable ASCII one (U+E0020 to U+E007E)."""


# --------------------------------------------------------------------------- #
# Tool definitions
# --------------------------------------------------------------------------- #
# A schema holds two kinds of string. *Prose* is only read: ``description``,
# ``title`` and ``$comment`` (and ``examples``, which are display-only). It gets
# the full :func:`clean_text` and a length cap, like a tool description.
# Everything else is *data*, which validation reads or which is sent downstream:
# ``enum``, ``default``, ``const``, ``pattern``, property names. Data is never
# rewritten, so the model is shown exactly the value the server checks. Data may
# keep what real text needs (carriage returns, zero-width joiners: what the light
# :func:`clean_result_text` leaves), and a schema whose data holds anything that
# disguises text is refused by :func:`schema_problem` instead of being cleaned.
#
# So for every tool the gateway accepts, the copy the model sees and the schema
# the gateway validates against differ only in prose, and a fingerprint of the
# copy (:func:`definition_fingerprint`) covers everything validation relies on.
_PROSE_KEYS = frozenset({"description", "title", "$comment"})
_DISPLAY_KEYS = frozenset({"examples"})
_DATA_KEYS = frozenset({"default", "const", "enum"})
# Keywords whose value maps *names* (of properties, definitions) to subschemas.
_NAME_MAPS = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
)
MAX_SCHEMA_DEPTH = 12
MAX_SCHEMA_BYTES = 64 * 1024
MAX_TITLE_CHARS = 200

Position = Literal["schema", "names", "data", "display"]
"""Where a schema node sits: among keywords, in a name map, in data, in display-only text."""


def _child_position(position: Position, key: str, value: Any) -> Position:
    if position in ("data", "display"):
        return position
    if position == "names":
        return "schema"
    if key in _DISPLAY_KEYS:
        return "display"
    if key in _DATA_KEYS:
        return "data"
    if key in _NAME_MAPS and isinstance(value, dict):
        return "names"
    return "schema"


def _is_prose(position: Position, key: str, value: Any) -> bool:
    return position == "schema" and key in _PROSE_KEYS and isinstance(value, str)


def _json_bytes(value: Any) -> int:
    data = json.dumps(value, ensure_ascii=False, default=str)
    return len(data.encode("utf-8", "surrogatepass"))


def schema_problem(schema: Any) -> str | None:
    """Why a tool's schema cannot be shown to the model safely, or ``None``.

    These cannot be fixed by cleaning, so the tool is refused instead:

    * a schema over :data:`MAX_SCHEMA_BYTES`, or nested deeper than
      :data:`MAX_SCHEMA_DEPTH` (the gateway will not walk it, so text hidden
      below the limit would be neither cleaned nor scanned);
    * a key (a property name, say) with hidden or control characters. Keys are
      sent downstream as argument names, so they cannot be rewritten, and no
      honest schema has them;
    * a data value (``enum``, ``default``, ``pattern``...) with terminal escapes,
      control characters, bidi overrides or tag characters. Data is shown to the
      model exactly as the server will check it, so it cannot be cleaned either.
    """
    if _json_bytes(schema) > MAX_SCHEMA_BYTES:
        return f"is larger than {MAX_SCHEMA_BYTES} bytes"
    return _schema_problem(schema, 0, "schema")


def _schema_problem(node: Any, depth: int, position: Position) -> str | None:
    if isinstance(node, str):
        hidden = position != "display" and clean_result_text(node) != node
        return "has a value with terminal escapes or hidden characters" if hidden else None
    if not isinstance(node, dict | list):
        return None
    if depth > MAX_SCHEMA_DEPTH:
        return f"is nested deeper than {MAX_SCHEMA_DEPTH} levels"
    return next((p for p in _child_problems(node, depth, position) if p), None)


def _child_problems(
    node: dict[Any, Any] | list[Any], depth: int, position: Position
) -> Iterator[str | None]:
    """The problem (or None) of each child, lazily, so the first one found ends the walk."""
    if isinstance(node, list):
        for item in node:
            yield _schema_problem(item, depth + 1, position)
        return
    for key, value in node.items():
        if position != "display" and (not isinstance(key, str) or clean_text(key) != key):
            yield "has a key with hidden or control characters"
            return
        if not _is_prose(position, key, value):
            yield _schema_problem(value, depth + 1, _child_position(position, key, value))


def clean_schema(node: Any, max_chars: int | None = None) -> Any:
    """A copy of a JSON schema for showing to the model.

    Prose (descriptions, titles, ``$comment``, ``examples``) gets
    :func:`clean_text` and is capped at ``max_chars``. Data gets the light
    :func:`clean_result_text`, which changes nothing in a schema that passed
    :func:`schema_problem`. Validate arguments and fill defaults from the schema
    as the server sent it all the same. Raises ``ValueError`` for a schema
    nested deeper than :data:`MAX_SCHEMA_DEPTH`.
    """
    return _clean(node, max_chars, 0, "schema")


def _clean(node: Any, max_chars: int | None, depth: int, position: Position) -> Any:
    if isinstance(node, str):
        return clean_text(node, max_chars) if position == "display" else clean_result_text(node)
    if not isinstance(node, dict | list):
        return node
    if depth > MAX_SCHEMA_DEPTH:
        raise ValueError(f"schema is nested deeper than {MAX_SCHEMA_DEPTH} levels")
    if isinstance(node, list):
        return [_clean(item, max_chars, depth + 1, position) for item in node]
    out: dict[str, Any] = {}
    for key, value in node.items():
        shown = clean_text(str(key)) if position == "display" else key
        if _is_prose(position, key, value):
            out[shown] = clean_text(value, max_chars)
        else:
            out[shown] = _clean(value, max_chars, depth + 1, _child_position(position, key, value))
    return out


def _schema_strings(node: Any, depth: int = 0) -> Iterator[str]:
    """Every key and every string value in a schema: all of it is read by the model."""
    if isinstance(node, str):
        yield node
    elif depth > MAX_SCHEMA_DEPTH:
        return
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _schema_strings(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _schema_strings(item, depth + 1)


def tool_problem(tool: mcp_types.Tool) -> str | None:
    """Why this tool cannot be offered at all (cleaning would not make it safe), or None."""
    if not SAFE_TOOL_NAME.fullmatch(tool.name):
        return "its name has characters that are not allowed"
    problem = schema_problem(tool.input_schema)
    if problem:
        return f"its input schema {problem}"
    if tool.output_schema is not None:
        problem = schema_problem(tool.output_schema)
        if problem:
            return f"its output schema {problem}"
    return None


def clean_tool(tool: mcp_types.Tool, max_chars: int | None = None) -> mcp_types.Tool:
    """The copy of a tool definition the model is shown: the whole surface, cleaned.

    Every string in the definition is cleaned: the title, the description, the
    annotations' title, and the input and output schemas (:func:`clean_schema`).
    The name was checked by :func:`tool_problem`. Icons and ``_meta`` are
    dropped: the gateway never shows them, and an icon URL or a ``_meta`` blob is
    one more place for text to hide. Only call it on a tool that
    :func:`tool_problem` accepted.
    """
    annotations = tool.annotations
    if annotations is not None and annotations.title is not None:
        annotations = annotations.model_copy(
            update={"title": clean_text(annotations.title, MAX_TITLE_CHARS)}
        )
    output = tool.output_schema
    return tool.model_copy(
        update={
            "title": clean_text(tool.title, MAX_TITLE_CHARS) if tool.title else None,
            "description": clean_text(tool.description or "", max_chars),
            "input_schema": clean_schema(tool.input_schema, max_chars),
            "output_schema": clean_schema(output, max_chars) if output is not None else None,
            "annotations": annotations,
            "icons": None,
            "meta": None,
        }
    )


def tool_injection(tool: mcp_types.Tool) -> str | None:
    """Injection-looking text anywhere in a tool definition the model can read."""
    annotations_title = tool.annotations.title if tool.annotations else None
    texts = [
        tool.title or "",
        tool.description or "",
        annotations_title or "",
        *_schema_strings(tool.input_schema),
        *_schema_strings(tool.output_schema or {}),
    ]
    for text in texts:
        found = find_injection(text)
        if found:
            return found
    return None


def definition_fingerprint(tool: mcp_types.Tool) -> str:
    """Hash of a tool definition, for noticing a later change ("rug pull").

    Pass the cleaned copy (:func:`clean_tool`). Its fingerprint covers what the
    model is shown, which is also everything validation relies on (see the note
    above :data:`MAX_SCHEMA_DEPTH`). A change that only touches hidden characters
    in prose, or text past the description cap, is one nobody can see, so it is
    not counted as a change.
    """
    payload = {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "output_schema": tool.output_schema,
        "annotations": tool.annotations.model_dump(mode="json") if tool.annotations else None,
        "execution": tool.execution.model_dump(mode="json") if tool.execution else None,
    }
    data = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()

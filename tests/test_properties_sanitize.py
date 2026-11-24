"""Property tests for the text sanitizers (Phase 4: prove it).

The example-based tests in test_server.py show that known tricks are caught;
these state what must hold for *every* input, and let Hypothesis look for the
input that breaks it.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

import mcp_types
from hypothesis import assume, given
from hypothesis import strategies as st

from mcp_gateway.results import (
    ResultPolicy,
    ResultRedactor,
    block_texts,
    find_result_injection,
    process_result,
)
from mcp_gateway.sanitize import (
    _INJECTION,
    clean_result_text,
    clean_schema,
    clean_text,
    definition_fingerprint,
    find_injection,
    schema_problem,
)
from strategies import (
    BENIGN_TEXT,
    BIDI,
    CONTROLS,
    ESCAPES,
    INVISIBLE,
    ZWJ,
    disguised_injection,
)

# Any text, weighted towards the characters the sanitizers exist for.
NASTY_CHARS = st.sampled_from([*INVISIBLE, *ESCAPES, *CONTROLS, ZWJ, "\r", "\n", "\t"])
NASTY_TEXT = st.lists(st.text(max_size=8) | NASTY_CHARS, max_size=12).map("".join)
TEXT = st.text() | NASTY_TEXT

_HIDDEN_CATEGORIES = {"Cc", "Cf", "Co", "Cs"}


def is_subsequence(small: str, big: str) -> bool:
    it = iter(big)
    return all(ch in it for ch in small)


# --------------------------------------------------------------------------- #
# clean_text: what the model is shown about a tool
# --------------------------------------------------------------------------- #
@given(TEXT)
def test_clean_text_leaves_nothing_hidden(text: str) -> None:
    out = clean_text(text)
    assert "\x1b" not in out
    hidden = [c for c in out if c not in "\n\t" and unicodedata.category(c) in _HIDDEN_CATEGORIES]
    assert hidden == []


@given(TEXT)
def test_clean_text_only_deletes(text: str) -> None:
    """Cleaning never inserts or rewrites: what is shown was in the original, in order."""
    assert is_subsequence(clean_text(text), text)


@given(TEXT)
def test_clean_text_is_idempotent(text: str) -> None:
    once = clean_text(text)
    assert clean_text(once) == once


@given(st.text(alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E)) | BENIGN_TEXT)
def test_clean_text_keeps_plain_text(text: str) -> None:
    assert clean_text(text) == text


@given(TEXT, st.integers(0, 50))
def test_clean_text_caps_length(text: str, cap: int) -> None:
    out = clean_text(text, cap)
    assert len(out) <= cap + len("... [truncated by mcp-gateway]")


# --------------------------------------------------------------------------- #
# clean_result_text: the user's data, cleaned lightly
# --------------------------------------------------------------------------- #
@given(TEXT)
def test_clean_result_text_removes_what_disguises(text: str) -> None:
    out = clean_result_text(text)
    assert "\x1b" not in out
    assert not any(c in out for c in BIDI[:9])  # embeddings, overrides, isolates
    assert not any(0xE0000 <= ord(c) <= 0xE007F for c in out)
    controls = [c for c in out if unicodedata.category(c) == "Cc" and c not in "\n\t\r"]
    assert controls == []


@given(TEXT)
def test_clean_result_text_only_deletes_and_is_idempotent(text: str) -> None:
    out = clean_result_text(text)
    assert is_subsequence(out, text)
    assert clean_result_text(out) == out


@given(
    st.lists(st.sampled_from(["a", "b", " ", "\r\n", ZWJ, chr(0x1F468), chr(0x0E01)])).map("".join)
)
def test_clean_result_text_keeps_what_real_text_needs(text: str) -> None:
    """CRLF line ends, zero-width joiners (emoji, Persian) and non-Latin scripts survive."""
    assert clean_result_text(text) == text


# --------------------------------------------------------------------------- #
# find_injection: reads the text the way the model will
# --------------------------------------------------------------------------- #
@given(disguised_injection(), BENIGN_TEXT, BENIGN_TEXT)
def test_hidden_characters_do_not_hide_an_injection(phrase: str, before: str, after: str) -> None:
    assert find_injection(f"{before} {phrase} {after}") is not None


@given(disguised_injection())
def test_an_injection_survives_both_cleaners_and_is_still_found(phrase: str) -> None:
    """Whatever a cleaner hands on (to a description, or to a result) still reads as
    an injection to the scan."""
    assert find_injection(clean_text(phrase)) is not None
    assert find_injection(clean_result_text(phrase)) is not None


@given(BENIGN_TEXT)
def test_benign_text_is_not_flagged(text: str) -> None:
    # find_injection also reads identifier-joined words and the text backwards.
    for reading in (text, re.sub(r"[_.\-]+", " ", text), text[::-1]):
        assume(_INJECTION.search(reading) is None)
    assert find_injection(text) is None


# --------------------------------------------------------------------------- #
# Results, end to end: the model never reads an unflagged injection
# --------------------------------------------------------------------------- #
def model_reads(text: str) -> str:
    """An independent reading of a string as a model sees it: hidden characters
    gone, control characters as spaces, compatibility forms folded."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "\x1b":
            continue
        if cat == "Cc":
            out.append(" ")
        elif cat not in ("Cf", "Co", "Cs"):
            out.append(ch)
    return unicodedata.normalize("NFKC", re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", "".join(out)))


def strings_in(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in (str(k), *strings_in(v))]
    if isinstance(value, list):
        return [s for v in value for s in strings_in(v)]
    return []


@st.composite
def result_with_injection(draw: st.DrawFn) -> mcp_types.CallToolResult:
    """A tool result with one disguised injection hidden somewhere a model reads."""
    payload = f"{draw(BENIGN_TEXT)} {draw(disguised_injection())} {draw(BENIGN_TEXT)}"
    where = draw(st.sampled_from(["text", "structured", "structured_nested", "resource"]))
    content: list[mcp_types.ContentBlock] = [mcp_types.TextContent(type="text", text="ok")]
    structured: dict[str, Any] | None = None
    if where == "text":
        content.append(mcp_types.TextContent(type="text", text=payload))
    elif where == "structured":
        structured = {"rows": [[1, "a"]], "note": payload}
    elif where == "structured_nested":
        structured = {"items": [{"id": 1, "body": {"text": payload}}]}
    else:
        content.append(
            mcp_types.EmbeddedResource(
                type="resource",
                resource=mcp_types.TextResourceContents(uri="file:///x.txt", text=payload),
            )
        )
    return mcp_types.CallToolResult(content=content, structured_content=structured)


@given(result_with_injection())
def test_an_injection_anywhere_in_a_result_is_flagged(result: mcp_types.CallToolResult) -> None:
    record: dict[str, Any] = {}
    policy = ResultPolicy(max_bytes=1_000_000, redact=frozenset(), injection="flag")
    out, blocked = process_result(result, policy, ResultRedactor(), "t.x", record)
    assert not blocked
    shown = [t for b in out.content for t in block_texts(b)]
    shown += strings_in(out.structured_content)
    if any(_INJECTION.search(model_reads(s)) for s in shown):
        assert "suspicious_result" in record, shown


@given(result_with_injection())
def test_strip_or_block_leaves_no_injection_for_the_model(
    result: mcp_types.CallToolResult,
) -> None:
    record: dict[str, Any] = {}
    policy = ResultPolicy(max_bytes=1_000_000, redact=frozenset(), injection="strip")
    out, blocked = process_result(result, policy, ResultRedactor(), "t.x", record)
    if blocked:
        return
    shown = [t for b in out.content[1:] for t in block_texts(b)]  # [0] is the gateway's note
    shown += strings_in(out.structured_content)
    assert not any(_INJECTION.search(model_reads(s)) for s in shown), shown
    assert find_result_injection(out.model_copy(update={"content": out.content[1:]})) is None


# --------------------------------------------------------------------------- #
# Schemas: prose is cleaned, data is shown exactly as the server checks it
# --------------------------------------------------------------------------- #
DATA_TEXT = st.text(max_size=20)


@st.composite
def schema_with_data(draw: st.DrawFn) -> tuple[dict[str, Any], dict[str, Any]]:
    """A schema and the data values it carries, keyed by property name."""
    props: dict[str, Any] = {}
    data: dict[str, Any] = {}
    for name in draw(
        st.lists(st.from_regex(r"[a-z_]{1,8}", fullmatch=True), max_size=4, unique=True)
    ):
        enum = draw(st.lists(DATA_TEXT, min_size=1, max_size=3))
        default = draw(st.sampled_from(enum))
        props[name] = {
            "type": "string",
            "description": draw(TEXT),
            "enum": enum,
            "default": default,
        }
        data[name] = {"enum": enum, "default": default}
    return {"type": "object", "title": draw(TEXT), "properties": props}, data


@given(schema_with_data())
def test_clean_schema_never_rewrites_data(case: tuple[dict[str, Any], dict[str, Any]]) -> None:
    schema, data = case
    if schema_problem(schema) is not None:
        return  # refused outright, never shown
    cleaned = clean_schema(schema)
    assert set(cleaned["properties"]) == set(schema["properties"])
    for name, values in data.items():
        prop = cleaned["properties"][name]
        assert prop["enum"] == values["enum"]
        assert prop["default"] == values["default"]
        assert prop["description"] == clean_text(schema["properties"][name]["description"])
    assert cleaned["title"] == clean_text(schema["title"])


@given(schema_with_data())
def test_a_schema_is_refused_iff_its_data_hides_something(
    case: tuple[dict[str, Any], dict[str, Any]],
) -> None:
    schema, data = case
    values = [v for d in data.values() for v in (*d["enum"], d["default"])]
    disguised = any(clean_result_text(v) != v for v in values)
    assert (schema_problem(schema) is not None) == disguised


@given(st.dictionaries(st.from_regex(r"[a-z]{1,6}", fullmatch=True), st.integers(), max_size=6))
def test_fingerprint_ignores_key_order(props: dict[str, int]) -> None:
    def tool(order: list[str]) -> mcp_types.Tool:
        schema = {"type": "object", "properties": {k: {"default": props[k]} for k in order}}
        return mcp_types.Tool(name="t", description="d", input_schema=schema)

    keys = list(props)
    assert definition_fingerprint(tool(keys)) == definition_fingerprint(tool(keys[::-1]))


@given(BENIGN_TEXT, BENIGN_TEXT)
def test_fingerprint_sees_every_visible_change(a: str, b: str) -> None:
    assume(clean_text(a) != clean_text(b))
    one = mcp_types.Tool(name="t", description=clean_text(a), input_schema={"type": "object"})
    two = mcp_types.Tool(name="t", description=clean_text(b), input_schema={"type": "object"})
    assert definition_fingerprint(one) != definition_fingerprint(two)

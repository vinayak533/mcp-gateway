"""Handling of untrusted text from downstream servers (Phase 10).

Tool names, descriptions, schemas and results all come from downstream
servers, which the gateway does not trust: a malicious or compromised server
can put instructions for the model in them ("tool poisoning", prompt
injection). The gateway cannot make an LLM immune to that, but it can:

* strip terminal escapes and invisible characters (zero-width, bidi
  overrides) that hide text from a human reviewer;
* cap lengths;
* flag text that looks like instructions to the model, and say so next to it;
* fingerprint each tool's definition so a later change ("rug pull") is noticed.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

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


def clean_text(text: str, max_chars: int | None = None) -> str:
    """Remove terminal escapes and invisible/control characters (keeps newlines and tabs)."""
    text = _ANSI.sub("", text)
    kept = [
        ch
        for ch in text
        if ch in "\n\t" or unicodedata.category(ch) not in ("Cc", "Cf", "Co", "Cs")
    ]
    out = "".join(kept)
    if max_chars is not None and len(out) > max_chars:
        out = out[:max_chars] + "... [truncated by mcp-gateway]"
    return out


def find_injection(text: str) -> str | None:
    """The first phrase that looks like an instruction to the model, if any."""
    match = _INJECTION.search(unicodedata.normalize("NFKC", text))
    return match.group(0) if match else None


# Keywords whose values are data, not schema: a "description" key inside a default
# value is part of what gets sent downstream and must not be rewritten.
_SCHEMA_DATA_KEYS = frozenset({"default", "const", "enum", "examples"})
MAX_SCHEMA_DEPTH = 12


def clean_schema(node: Any, max_chars: int | None = None, depth: int = 0) -> Any:
    """A copy of a JSON schema with every ``description`` / ``title`` string cleaned.

    Parameter descriptions reach the model just like the tool's own description,
    so they get the same treatment (:func:`clean_text`). Data-valued keywords
    (``default``, ``enum``, ...) are left untouched.
    """
    if depth > MAX_SCHEMA_DEPTH:
        return node
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key in ("description", "title") and isinstance(value, str):
                out[key] = clean_text(value, max_chars)
            elif key in _SCHEMA_DATA_KEYS:
                out[key] = value
            else:
                out[key] = clean_schema(value, max_chars, depth + 1)
        return out
    if isinstance(node, list):
        return [clean_schema(item, max_chars, depth + 1) for item in node]
    return node


def _schema_descriptions(node: Any, depth: int = 0) -> list[str]:
    if depth > 12:  # noqa: PLR2004
        return []
    out: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("description", "title") and isinstance(value, str):
                out.append(value)
            else:
                out.extend(_schema_descriptions(value, depth + 1))
    elif isinstance(node, list):
        for item in node:
            out.extend(_schema_descriptions(item, depth + 1))
    return out


def tool_injection(tool: mcp_types.Tool) -> str | None:
    """Injection-looking text anywhere in a tool's title, description or schema."""
    texts = [tool.title or "", tool.description or "", *_schema_descriptions(tool.input_schema)]
    for text in texts:
        found = find_injection(text)
        if found:
            return found
    return None


def definition_fingerprint(tool: mcp_types.Tool) -> str:
    """Hash of everything the model or the policy relies on in a tool definition."""
    payload = {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "annotations": tool.annotations.model_dump(mode="json") if tool.annotations else None,
    }
    data = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(data.encode("utf-8", "surrogatepass")).hexdigest()

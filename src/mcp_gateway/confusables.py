"""Look-alike characters folded to the letters they imitate (Unicode TR39 skeleton).

"ignore" spelled with a Cyrillic o (U+043E) reads as "ignore" to a model, but not to a regular
expression. Unicode's security data (UTS #39, ``confusables.txt``) maps each
confusable character to a prototype; the *skeleton* of a string is NFD, minus
default-ignorable characters, with every character replaced by its prototype,
then NFD again (https://www.unicode.org/reports/tr39/#def-skeleton). Two strings
that look alike have the same skeleton.

The data file is vendored in ``data/unicode/`` with Unicode's license, pinned to
:data:`VERSION` and :data:`SHA256`; ``scripts/update_confusables.py`` replaces it.
Nothing is fetched at runtime: a file that does not match the checksum is an
error, not a reason to download.

Not done: the *bidi* skeleton's display reordering (UTS #39 since 16.0); the
injection scanner reads text backwards separately. Default-ignorable characters
are approximated by the scanner's invisible-character class, which removes every
format character and more.
"""

from __future__ import annotations

import functools
import hashlib
import unicodedata
from pathlib import Path

DATA = Path(__file__).parent / "data" / "unicode" / "confusables.txt"
VERSION = "18.0.0"
SHA256 = "6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92"


class ConfusablesError(RuntimeError):
    """The vendored data is missing, altered or not the pinned version."""


def parse(raw: bytes) -> dict[int, str]:
    """``{code point: prototype}`` from the bytes of a ``confusables.txt``."""
    text = raw.decode("utf-8-sig")
    if f"# Version: {VERSION}\n" not in text[:2000]:
        raise ConfusablesError(f"confusables.txt is not Unicode version {VERSION}")
    table: dict[int, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        data = line.split("#", 1)[0].strip()
        if not data:
            continue
        fields = [f.strip() for f in data.split(";")]
        try:
            source = int(fields[0], 16)
            target = "".join(chr(int(cp, 16)) for cp in fields[1].split())
        except (IndexError, ValueError):
            raise ConfusablesError(f"confusables.txt line {number} is malformed") from None
        if not target or source in table:
            raise ConfusablesError(f"confusables.txt line {number} is malformed")
        table[source] = target
    return table


@functools.cache
def table() -> dict[int, str]:
    """The pinned mapping, read and checked once (a ``str.translate`` table)."""
    try:
        raw = DATA.read_bytes()
    except OSError as exc:
        raise ConfusablesError(f"cannot read {DATA}: {exc}") from None
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ConfusablesError(f"{DATA} does not match its pinned checksum")
    return parse(raw)


def skeleton(text: str) -> str:
    """The UTS #39 (internal) skeleton of ``text``."""
    from mcp_gateway.sanitize import _invisible  # noqa: PLC0415 - sanitize imports this module

    decomposed = _invisible().sub("", unicodedata.normalize("NFD", text))
    return unicodedata.normalize("NFD", decomposed.translate(table()))

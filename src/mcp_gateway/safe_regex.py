"""Regular expressions with a time limit.

Python's ``re`` cannot be interrupted, and it holds the interpreter lock for the
whole match: one pattern such as ``^(a|a)*$`` on thirty characters stops every
session of the gateway, worker thread or not. Two kinds of pattern must not be
able to do that: those in a tool's input schema (written by a server nobody
trusts) and those in a policy rule (trusted, but matched against values the
agent chooses).

Both run here on the ``regex`` module, which checks a deadline while it matches
and releases the lock. Its default mode reads what ``re`` reads;
:func:`pattern_problem` refuses the few spellings the two understand
differently, so a policy pattern means exactly what ``re`` says it means.
"""

from __future__ import annotations

import functools
import re
import warnings

import regex

# regex reads `{e<=1}` as "allow one error" and `[[:alpha:]]` as a class; to `re`
# both are literal text.
_FUZZY = re.compile(r"\{[0-9eids<=,+: ]*[eids][0-9eids<=,+: ]*\}")
_POSIX_CLASS = re.compile(r"\[:\^?\w+:\]")


class RegexTimeoutError(Exception):
    """The match did not finish in time."""


class RegexSyntaxError(Exception):
    """The pattern cannot be read."""


@functools.lru_cache(maxsize=1024)
def _compiled(pattern: str) -> regex.Pattern[str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return regex.compile(pattern)
    except (regex.error, OverflowError, RecursionError, ValueError) as exc:
        raise RegexSyntaxError(str(exc)) from None


def pattern_problem(pattern: str) -> str | None:
    """Why a policy may not use ``pattern``, or ``None``: it must mean the same to ``re``."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(pattern)
        _compiled(pattern)
    except (re.error, OverflowError, RecursionError, RegexSyntaxError) as exc:
        return f"pattern is not a valid regular expression: {exc}"
    if _FUZZY.search(pattern):
        return "pattern has '{...}' that is not a repeat count: escape it, '\\{...\\}'"
    if _POSIX_CLASS.search(pattern):
        return "pattern uses a POSIX class such as [:alpha:], which is not supported"
    return None


def search(pattern: str, text: str, seconds: float) -> bool:
    """Whether ``pattern`` matches anywhere in ``text``."""
    try:
        return _compiled(pattern).search(text, timeout=seconds, concurrent=True) is not None
    except TimeoutError:
        raise RegexTimeoutError from None


def fullmatch(pattern: str, text: str, seconds: float) -> bool:
    """Whether ``pattern`` matches the whole of ``text``."""
    try:
        return _compiled(pattern).fullmatch(text, timeout=seconds, concurrent=True) is not None
    except TimeoutError:
        raise RegexTimeoutError from None

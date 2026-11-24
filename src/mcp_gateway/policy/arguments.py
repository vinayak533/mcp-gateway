"""Per-argument constraints: required, max_length, pattern, allowed_values, minimum/maximum.

A constraint that does not fit the value's type is a denial, never a skip:
``pattern`` on a number, ``minimum`` on a string, and so on. Booleans are not
numbers here (in Python ``True == 1``, which would let ``true`` pass
``allowed_values: [1]``).
"""

from __future__ import annotations

import json
import math
from typing import Any

from mcp_gateway.policy.models import ArgumentConstraint
from mcp_gateway.safe_regex import RegexTimeoutError, fullmatch

MISSING: Any = object()


PATTERN_SECONDS = 0.25
"""The pattern is the policy author's, but the value is the agent's: no match may stall us."""


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _same_value(a: object, b: object) -> bool:
    if _is_number(a) and _is_number(b):
        return a == b
    return type(a) is type(b) and a == b


def check_argument(name: str, rule: ArgumentConstraint, value: object) -> str | None:
    """``None`` if the argument passes, else the reason it is denied."""
    if value is MISSING:
        return f"argument {name!r} is required" if rule.required else None
    if value is None:
        # Treat an explicit null like a value: only `required: false` with no other checks passes.
        if rule.required or any(
            v is not None
            for v in (
                rule.max_length,
                rule.pattern,
                rule.allowed_values,
                rule.minimum,
                rule.maximum,
            )
        ):
            return f"argument {name!r} must not be null"
        return None

    if rule.max_length is not None:
        try:
            length = (
                len(value)
                if isinstance(value, str)
                else len(json.dumps(value, ensure_ascii=False, default=str))
            )
        except (RecursionError, ValueError):
            return f"argument {name!r} is nested too deeply to check"
        if length > rule.max_length:
            return f"argument {name!r} is longer than {rule.max_length} characters"

    if rule.pattern is not None:
        if not isinstance(value, str):
            return f"argument {name!r} must be a string"
        try:
            matches = fullmatch(rule.pattern, value, PATTERN_SECONDS)
        except RegexTimeoutError:
            return f"argument {name!r} took too long to check against the allowed pattern"
        if not matches:
            return f"argument {name!r} does not match the allowed pattern"

    if rule.allowed_values is not None and not any(
        _same_value(value, allowed) for allowed in rule.allowed_values
    ):
        return f"argument {name!r} is not one of the allowed values"

    if rule.minimum is not None or rule.maximum is not None:
        number = _finite(value)
        if number is None:
            return f"argument {name!r} must be a finite number"
        if rule.minimum is not None and number < rule.minimum:
            return f"argument {name!r} is below the minimum {rule.minimum:g}"
        if rule.maximum is not None and number > rule.maximum:
            return f"argument {name!r} is above the maximum {rule.maximum:g}"
    return None


def _finite(value: Any) -> float | None:
    """``value`` as a finite float, or None (not a number, NaN, infinite, or too big)."""
    if not _is_number(value):
        return None
    try:
        number = float(value)
    except OverflowError:  # an int beyond the float range, such as 10**400
        return None
    return number if math.isfinite(number) else None

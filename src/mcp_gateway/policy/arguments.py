"""Per-argument constraints: required, max_length, pattern, allowed_values, minimum/maximum.

A constraint that does not fit the value's type is a denial, never a skip:
``pattern`` on a number, ``minimum`` on a string, and so on. Booleans are not
numbers here (in Python ``True == 1``, which would let ``true`` pass
``allowed_values: [1]``).
"""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from typing import Any

from mcp_gateway.policy.models import ArgumentConstraint

MISSING: Any = object()


@lru_cache(maxsize=256)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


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
        length = (
            len(value)
            if isinstance(value, str)
            else len(json.dumps(value, ensure_ascii=False, default=str))
        )
        if length > rule.max_length:
            return f"argument {name!r} is longer than {rule.max_length} characters"

    if rule.pattern is not None:
        if not isinstance(value, str):
            return f"argument {name!r} must be a string"
        if _compiled(rule.pattern).fullmatch(value) is None:
            return f"argument {name!r} does not match the allowed pattern"

    if rule.allowed_values is not None and not any(
        _same_value(value, allowed) for allowed in rule.allowed_values
    ):
        return f"argument {name!r} is not one of the allowed values"

    if rule.minimum is not None or rule.maximum is not None:
        if not _is_number(value) or not math.isfinite(float(value)):  # type: ignore[arg-type]
            return f"argument {name!r} must be a finite number"
        number = float(value)  # type: ignore[arg-type]
        if rule.minimum is not None and number < rule.minimum:
            return f"argument {name!r} is below the minimum {rule.minimum:g}"
        if rule.maximum is not None and number > rule.maximum:
            return f"argument {name!r} is above the maximum {rule.maximum:g}"
    return None

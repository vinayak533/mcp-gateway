"""Checking arguments against an input schema that an untrusted server wrote.

``jsonschema`` is built for schemas you trust. Used as it comes, a hostile one can

* make the gateway fetch any URL or read any file (``$ref`` to another document);
* hang it: a ``pattern`` that backtracks, or ``$ref``\\ s that double at each step;
* (with the agent's help) hang it on ``uniqueItems``, which is quadratic.

So: references resolve inside the schema only, patterns run on
:mod:`mcp_gateway.safe_regex`, ``uniqueItems`` is linear, and the whole check has
:data:`CHECK_SECONDS`. Whatever cannot be checked is refused
(:class:`SchemaCheckError`), never skipped.
"""

from __future__ import annotations

import functools
import itertools
import time
from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from typing import TYPE_CHECKING, Any

from mcp_gateway.safe_regex import RegexSyntaxError, RegexTimeoutError, search

CHECK_SECONDS = 1.0
MAX_ERRORS = 50
"""Errors collected before sorting; only a few are shown, and each quotes the value."""

_deadline: ContextVar[float] = ContextVar("schema_check_deadline")

if TYPE_CHECKING:
    from jsonschema.exceptions import ValidationError

# jsonschema is imported when first needed, not with this module: importing it costs
# about 1.4 s (its format checkers build a grammar), which used to come before the
# gateway's MCP handshake, and Claude Code waits only 5 s for that. The gateway
# calls preload() in the background once it is serving.

Keyword = Callable[[Any, Any, Any, Any], "Iterator[ValidationError] | None"]


def preload() -> None:
    """Import jsonschema now (in a worker thread), so no call waits for it."""
    import jsonschema  # noqa: F401, PLC0415


def _error(message: str) -> ValidationError:
    from jsonschema.exceptions import ValidationError  # noqa: PLC0415

    return ValidationError(message)


class SchemaCheckError(Exception):
    """The arguments cannot be checked against this schema (the message completes "it ...")."""


class _OutOfTimeError(Exception):
    pass


def _time_left() -> float:
    left = _deadline.get() - time.monotonic()
    if left <= 0:
        raise _OutOfTimeError
    return left


def _search(pattern: str, text: str) -> bool:
    return search(pattern, text, _time_left())


# --------------------------------------------------------------------------- #
# Keywords that run a pattern, or cost more than linear time
# --------------------------------------------------------------------------- #
def _pattern(
    validator: Any, pattern: str, instance: Any, _schema: Any
) -> Iterator[ValidationError]:
    if validator.is_type(instance, "string") and not _search(pattern, instance):
        yield _error(f"{instance!r} does not match {pattern!r}")


def _pattern_properties(
    validator: Any, patterns: Mapping[str, Any], instance: Any, _schema: Any
) -> Iterator[ValidationError]:
    if not validator.is_type(instance, "object"):
        return
    for pattern, subschema in patterns.items():
        for key, value in instance.items():
            if _search(pattern, key):
                yield from validator.descend(value, subschema, path=key, schema_path=pattern)


def _additional_properties(
    validator: Any, allowed: Any, instance: Any, schema: Any
) -> Iterator[ValidationError]:
    if not validator.is_type(instance, "object"):
        return
    known = schema.get("properties", {})
    patterns = schema.get("patternProperties", {})
    extras = [
        key for key in instance if key not in known and not any(_search(p, key) for p in patterns)
    ]
    if validator.is_type(allowed, "object"):
        for key in extras:
            yield from validator.descend(instance[key], allowed, path=key)
    elif not allowed and extras:
        shown = ", ".join(repr(key) for key in extras[:10])
        verb = "was" if len(extras) == 1 else "were"
        yield _error(f"Additional properties are not allowed ({shown} {verb} unexpected)")


def _identity(value: Any) -> Any:
    """A hashable stand-in, equal exactly when JSON Schema calls two values equal."""
    if isinstance(value, bool):  # 1 and 1.0 are one value, true is another
        return ("bool", value)
    if isinstance(value, dict):
        return ("object", frozenset((k, _identity(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", tuple(_identity(v) for v in value))
    return value


def _unique_items(
    validator: Any, unique: Any, instance: Any, _schema: Any
) -> Iterator[ValidationError]:
    if not unique or not validator.is_type(instance, "array"):
        return
    if len({_identity(item) for item in instance}) != len(instance):
        yield _error("the array has non-unique elements")


_REPLACED: dict[str, Keyword] = {
    "pattern": _pattern,
    "patternProperties": _pattern_properties,
    "additionalProperties": _additional_properties,
    "uniqueItems": _unique_items,
}


def _timed(keyword: Keyword) -> Keyword:
    @functools.wraps(keyword)
    def run(
        validator: Any, value: Any, instance: Any, schema: Any
    ) -> Iterator[ValidationError] | None:
        _time_left()
        return keyword(validator, value, instance, schema)

    return run


def _evolve(self: Any, **changes: Any) -> Any:
    # The stock method picks the class again from the subschema's `$schema`, so a
    # nested `$schema` would switch back to the unguarded keywords.
    cls = type(self)
    for field in cls.__attrs_attrs__:
        if field.init:
            changes.setdefault(field.alias, getattr(self, field.name))
    return cls(**changes)


@functools.cache
def _guarded(base: Any) -> Any:
    """``base`` (one JSON Schema draft) with every keyword timed and the costly ones replaced."""
    import jsonschema.validators  # noqa: PLC0415

    keywords = {
        name: _timed(_REPLACED.get(name, keyword)) for name, keyword in base.VALIDATORS.items()
    }
    cls = jsonschema.validators.extend(base, keywords)  # type: ignore[no-untyped-call]
    cls.evolve = _evolve
    return cls


# --------------------------------------------------------------------------- #
# The check
# --------------------------------------------------------------------------- #
def _keys(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _keys(item)


def compile_schema(schema: Mapping[str, Any]) -> Any:
    """A validator for ``schema``. Raises :class:`SchemaCheckError` if it is not usable."""
    import jsonschema  # noqa: PLC0415
    import referencing  # noqa: PLC0415

    base: Any = jsonschema.validators.validator_for(schema)
    try:
        # No format checker: it would compile patterns with `re`, which cannot read
        # everything JSON Schema allows (`\p{L}`). _pattern reports unreadable ones.
        base.check_schema(schema, format_checker=None)
    except jsonschema.SchemaError:
        raise SchemaCheckError("has an invalid input schema") from None
    except RecursionError:
        raise SchemaCheckError("has an input schema nested too deeply to check") from None
    keys = set(_keys(schema))
    if "patternProperties" in keys and "unevaluatedProperties" in keys:
        # Deep inside, jsonschema matches these patterns with `re`.
        raise SchemaCheckError(
            "uses patternProperties together with unevaluatedProperties, which the gateway "
            "cannot check safely"
        )
    return _guarded(base)(schema, registry=referencing.Registry())


def check_arguments(
    validator: Any, arguments: Mapping[str, Any], seconds: float = CHECK_SECONDS
) -> list[ValidationError]:
    """The first errors, sorted by path. Raises :class:`SchemaCheckError`."""
    import referencing.exceptions  # noqa: PLC0415

    token = _deadline.set(time.monotonic() + seconds)
    try:
        errors = list(itertools.islice(validator.iter_errors(arguments), MAX_ERRORS))
    except (_OutOfTimeError, RegexTimeoutError):
        raise SchemaCheckError("has an input schema that takes too long to check") from None
    except RegexSyntaxError:
        raise SchemaCheckError("has an input schema with a pattern that cannot be read") from None
    except referencing.exceptions.Unresolvable:
        raise SchemaCheckError(
            "has an input schema that refers to something outside itself"
        ) from None
    except RecursionError:
        raise SchemaCheckError("has an input schema that refers to itself without end") from None
    finally:
        _deadline.reset(token)
    return sorted(errors, key=lambda e: [str(part) for part in e.absolute_path])

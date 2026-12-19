"""Strict JSON decoding of a capped response body."""

import json
import re
from typing import Any, Final

# Real documents nest a few levels: discovery 2, a key set 3, claims 4 at most.
# The limit is explicit so the outcome does not depend on how much stack the
# interpreter has, which decides when Python's own JSON code gives up.
MAX_JSON_DEPTH: Final = 64

# A JSON string, escapes included; linear, so hostile input cannot slow it down.
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)
_BRACKET = re.compile(r"[\[\]{}]")


def _refuse_constant(name: str) -> Any:
    """Refuse NaN, Infinity and -Infinity, which are not JSON."""
    raise ValueError(f"{name} is not valid JSON")


def _too_deep() -> ValueError:
    """Return the error for a document nested deeper than the limit."""
    return ValueError(f"The document is nested more than {MAX_JSON_DEPTH} levels deep")


def _require_text_depth(text: str) -> None:
    """Refuse JSON text that nests deeper than the limit, before it is decoded.

    Brackets inside strings do not count, so strings are cut out first.
    """
    depth = 0
    for bracket in _BRACKET.findall(_STRING.sub("", text)):
        depth += 1 if bracket in "[{" else -1
        if depth > MAX_JSON_DEPTH:
            raise _too_deep()


def require_depth(value: Any) -> None:
    """Refuse a decoded value that nests deeper than the limit, without recursion."""
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        match item:
            case dict():
                children = list(item.values())
            case list():
                children = item
            case _:
                continue
        if depth > MAX_JSON_DEPTH:
            raise _too_deep()
        pending.extend((child, depth + 1) for child in children)


def require_strict_json(value: Any) -> None:
    """Raise ValueError unless a decoded value encodes again as strict UTF-8 JSON.

    Finds nesting deeper than the limit, NaN, the infinities (also from a number
    that overflowed), and a string holding a lone surrogate, which could not be
    encoded again when a token is hashed or sent.
    """
    require_depth(value)
    json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")


def string_list(value: Any) -> tuple[str, ...] | None:
    """Return a list whose items are all strings as a tuple, else None."""
    match value:
        case list():
            # No pattern matches every item of an array of any length.
            strings = tuple(item for item in value if isinstance(item, str))
            return strings if len(strings) == len(value) else None
        case _:
            return None


def decode_json(body: bytes) -> Any:
    """Decode a JSON document, raising ValueError for anything that is not strict JSON.

    Refuses bytes that are not UTF-8, nesting deeper than the limit, NaN and
    the infinities, a number that overflows to infinity, and a string holding a
    lone surrogate.
    """
    text = body.decode("utf-8")
    _require_text_depth(text)
    value = json.loads(text, parse_constant=_refuse_constant)
    require_strict_json(value)
    return value

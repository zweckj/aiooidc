"""Strict JSON decoding of a capped response body."""

import json
from typing import Any


def _refuse_constant(name: str) -> Any:
    """Refuse NaN, Infinity and -Infinity, which are not JSON."""
    raise ValueError(f"{name} is not valid JSON")


def require_strict_json(value: Any) -> None:
    """Raise ValueError unless a decoded value encodes again as strict UTF-8 JSON.

    Finds NaN, the infinities (also from a number that overflowed), a string
    holding a lone surrogate, which could not be encoded again when a token is
    hashed or sent, and nesting too deep to encode.
    """
    try:
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except RecursionError as err:
        raise ValueError("The document is nested too deeply") from err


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

    Refuses bytes that are not UTF-8, NaN and the infinities, a number that
    overflows to infinity, a string holding a lone surrogate and nesting too
    deep to decode.
    """
    try:
        value = json.loads(body.decode("utf-8"), parse_constant=_refuse_constant)
    except RecursionError as err:
        raise ValueError("The document is nested too deeply") from err
    require_strict_json(value)
    return value

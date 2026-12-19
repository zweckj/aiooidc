"""Strict JSON decoding."""

from typing import Any

import pytest

from aiooidc._core.decoding import MAX_JSON_DEPTH, decode_json, require_strict_json


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b'{"a": "\xff"}', id="not-utf8"),
        pytest.param(b'{"a": "\xed\xa0\x80"}', id="utf8-encoded-surrogate"),
        pytest.param(b"NaN", id="nan"),
        pytest.param(b'{"a": Infinity}', id="infinity"),
        pytest.param(b"[-Infinity]", id="minus-infinity"),
        pytest.param(b"1e999", id="overflow"),
        pytest.param(b'{"a": -1e999}', id="negative-overflow"),
        pytest.param(b'"\\ud800"', id="lone-high-surrogate"),
        pytest.param(b'{"a": "x\\udc00"}', id="lone-low-surrogate"),
        pytest.param(b'{"\\ud800": 1}', id="lone-surrogate-key"),
        pytest.param(b"", id="empty"),
        pytest.param(b"{", id="truncated"),
        pytest.param(b"{'a': 1}", id="single-quotes"),
        pytest.param(b'{"a": 1,}', id="trailing-comma"),
        pytest.param(b'"a\nb"', id="control-character"),
        pytest.param(b"\xef\xbb\xbf{}", id="bom"),
        pytest.param(b"{} {}", id="two-documents"),
        pytest.param(b"1" * 5000, id="integer-too-long"),
    ],
)
def test_refused(body: bytes) -> None:
    """Test input that strict JSON decoders refuse is refused."""
    with pytest.raises(ValueError):  # noqa: PT011  # any ValueError is a refusal
        decode_json(body)


@pytest.mark.parametrize(
    ("body", "value"),
    [
        (b'{"a": [1, 2.5, true, null, "x"]}', {"a": [1, 2.5, True, None, "x"]}),
        (b'"\\ud83d\\ude00"', "\U0001f600"),
        (b' \n{"a": 1}\t', {"a": 1}),
        ('"é"'.encode(), "é"),
        (b"1e308", 1e308),
        (b"null", None),
        # Kept as an int; nothing depends on its size.
        (b"18446744073709551616", 18446744073709551616),
    ],
    ids=[
        "object",
        "surrogate-pair",
        "whitespace",
        "non-ascii",
        "large-float",
        "null",
        "big-integer",
    ],
)
def test_accepted(body: bytes, value: Any) -> None:
    """Test strict JSON decodes, a surrogate pair included."""
    assert decode_json(body) == value


def _nested(depth: int, opener: bytes = b"[", closer: bytes = b"]") -> bytes:
    """Return JSON text that nests arrays, or objects, this many levels deep."""
    if opener == b"[":
        return opener * depth + closer * depth
    return b'{"a": ' * (depth - 1) + b"{}" + b"}" * (depth - 1)


@pytest.mark.parametrize(("opener", "closer"), [(b"[", b"]"), (b"{", b"}")])
def test_nesting_up_to_the_limit_is_accepted(opener: bytes, closer: bytes) -> None:
    """Test nesting exactly MAX_JSON_DEPTH levels deep decodes."""
    decode_json(_nested(MAX_JSON_DEPTH, opener, closer))


@pytest.mark.parametrize(("opener", "closer"), [(b"[", b"]"), (b"{", b"}")])
@pytest.mark.parametrize("depth", [MAX_JSON_DEPTH + 1, 100_000])
def test_nesting_beyond_the_limit_is_refused(
    opener: bytes, closer: bytes, depth: int
) -> None:
    """Test one level more than the limit is refused, whatever the stack size."""
    with pytest.raises(ValueError, match="nested more than"):
        decode_json(_nested(depth, opener, closer))


def test_brackets_inside_strings_do_not_count() -> None:
    """Test brackets in a string, escaped quotes included, are not nesting."""
    text = '{"a": "' + "[{" * 200 + '\\" ]] ' + '"}'
    assert decode_json(text.encode())["a"].startswith("[{")


def _nested_value(depth: int) -> list[object]:
    """Return a decoded value that nests lists this many levels deep."""
    value: list[object] = []
    for _ in range(depth - 1):
        value = [value]
    return value


def test_strict_check_follows_the_limit() -> None:
    """Test a decoded value is refused one level past the limit, not before."""
    require_strict_json(_nested_value(MAX_JSON_DEPTH))
    require_strict_json({"a": _nested_value(MAX_JSON_DEPTH - 1)})

    with pytest.raises(ValueError, match="nested more than"):
        require_strict_json(_nested_value(MAX_JSON_DEPTH + 1))
    with pytest.raises(ValueError, match="nested more than"):
        require_strict_json({"a": _nested_value(MAX_JSON_DEPTH)})
    with pytest.raises(ValueError, match="nested more than"):
        require_strict_json(_nested_value(100_000))


@pytest.mark.parametrize(
    "value",
    [{"a": float("nan")}, [float("inf")], {"sub": "\ud800"}, ["ok", ["\udc00"]]],
    ids=["nan", "infinity", "lone-surrogate", "nested-surrogate"],
)
def test_strict_check(value: object) -> None:
    """Test the shared check refuses what decode_json refuses."""
    with pytest.raises(ValueError):  # noqa: PT011  # any ValueError is a refusal
        require_strict_json(value)

"""Strict JSON decoding."""

from typing import Any

import pytest

from aiooidc._core.decoding import decode_json, require_strict_json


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
        pytest.param(b"[" * 100_000 + b"]" * 100_000, id="deeply-nested"),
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


def test_moderate_nesting_is_accepted() -> None:
    """Test nesting far deeper than any real document still decodes."""
    value = decode_json(b"[" * 100 + b"]" * 100)

    for _ in range(99):
        value = value[0]
    assert value == []


def test_strict_check_refuses_nesting_too_deep_to_encode() -> None:
    """Test a decoded value nested beyond the recursion limit is refused."""
    value: list[object] = []
    for _ in range(100_000):
        value = [value]

    with pytest.raises(ValueError, match="nested too deeply"):
        require_strict_json(value)


@pytest.mark.parametrize(
    "value",
    [{"a": float("nan")}, [float("inf")], {"sub": "\ud800"}, ["ok", ["\udc00"]]],
    ids=["nan", "infinity", "lone-surrogate", "nested-surrogate"],
)
def test_strict_check(value: object) -> None:
    """Test the shared check refuses what decode_json refuses."""
    with pytest.raises(ValueError):  # noqa: PT011  # any ValueError is a refusal
        require_strict_json(value)

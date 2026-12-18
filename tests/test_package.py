"""Checks on the package itself."""

from importlib import resources

import aiooidc.rp


def test_package_is_typed() -> None:
    """Type checkers only read the annotations of a package that ships py.typed."""
    assert aiooidc.rp.__doc__
    assert resources.files("aiooidc").joinpath("py.typed").is_file()

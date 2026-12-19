"""Checks on the package itself."""

from importlib import resources
import subprocess
import sys

import aiooidc.rp


def test_package_is_typed() -> None:
    """Type checkers only read the annotations of a package that ships py.typed."""
    assert aiooidc.rp.__doc__
    assert resources.files("aiooidc").joinpath("py.typed").is_file()


def test_package_imports_in_a_fresh_process() -> None:
    """Test aiooidc.rp imports on its own, before anything else loads cryptography.

    cryptography 3.4.0 has a circular import that only shows when PyJWT is the
    first to import it; in this test session trustme imports it earlier.
    """
    result = subprocess.run(
        [sys.executable, "-c", "import aiooidc.rp"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr

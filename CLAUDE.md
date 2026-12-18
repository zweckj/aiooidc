# aiooidc

A strict, async OpenID Connect library on aiohttp. Home Assistant uses it to decide whether a
sign-in is genuine, so a bug here is an authentication bypass. Prefer refusing to guessing.

The build plan is `PLAN.md` (a local file, not committed). Its last section, "Build brief",
wins over everything above it.

## Commands

```sh
uv sync                  # create .venv with the development tools
uv run pytest            # fails below 100% branch coverage
uv run pytest tests/test_x.py::test_name
uv run ruff check .
uv run ruff format .
uv run ty check          # covers src and tests; warnings fail
```

## Layout

- `src/aiooidc/rp/`: the relying party. The only public API; applications import from
  `aiooidc.rp` and nowhere else.
- `src/aiooidc/_core/`: protocol rules without I/O (metadata and key set parsing, the algorithm
  allowlist, ID token claim rules, PKCE, errors). Private. It takes plain data, never does HTTP
  and never imports `rp`.
- A provider role (`op`) may come later. `rp` must never import it.
- `tests/`: the fake provider is a real aiohttp application and stays in `tests/`; there is no
  public testing module.

## Rules

- Runtime dependencies are `aiohttp` and `PyJWT[crypto]`, with lower bounds only. No other
  runtime dependency and no Home Assistant import.
- The application passes in the `ClientSession`. The library never creates one, never follows a
  redirect and never reads a response without a size cap.
- No blocking call in async code.
- Which condition raises which error class is public API: changing it is a breaking change.
- Coverage stays at 100% branch. A `# pragma: no cover`, `# ty: ignore[rule]` or `# noqa` needs a
  reason on the same line.
- The lint rules ignored in `pyproject.toml` each carry their reason. Add one only with a reason.
- GitHub Actions are pinned by commit hash, with the version as a comment.
- The `lowest` CI job proves the dependency lower bounds; raise a bound only when that job
  needs it.

## Releasing

Set `version` in `pyproject.toml`, merge, then publish a GitHub release with the tag
`v<version>`. The release workflow tests, builds and uploads to PyPI through trusted
publishing; there is no API token.

# aiooidc

A strict, async OpenID Connect library on aiohttp. Home Assistant uses it to decide whether a
sign-in is genuine, so a bug here is an authentication bypass. Prefer refusing to guessing.

The build plan is `PLAN.md` (a local file, not committed). Its first part, sections S1 to S13,
is the specification; the history below it is background.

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

- Runtime dependencies are `aiohttp`, `cryptography`, `PyJWT[crypto]` and `yarl`, with lower
  bounds only. No other runtime dependency and no Home Assistant import.
- The relying party is extracted from Home Assistant's OIDC client. Its behaviour differs from
  that client only where a general-purpose library needs it to, and every such difference is
  agreed with the maintainer before it is made.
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

Set `version` in `pyproject.toml`, merge, then push the tag `v<version>`. The release
workflow tests and builds, signs the files with sigstore and attaches them to a draft GitHub
release. It then waits for the maintainer's approval in the `pypi` environment, uploads to
PyPI through trusted publishing (there is no API token), and only then publishes the GitHub
release.

Releases are immutable: once published, the files and the tag of a release can never change,
and the tag name can never be used again. A run that fails before the PyPI upload can be
undone by deleting the draft release and the tag.

Until the relying party is complete, releases are pre-releases of `0.0.1` (`0.0.1a1`, ...).
The first full release is `0.0.1`.

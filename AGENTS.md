# aiooidc

A strict, async OpenID Connect library on aiohttp. Applications use it to decide whether a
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
uv run mypy              # strict, src only: applications may check with mypy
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
  bounds only. No other runtime dependency.
- Behaviour is specified in `PLAN.md`: what is accepted or refused, which request is sent, and
  which error class and `reason` are raised. Any change to it is agreed with the maintainer
  before it is made.
- The repository is generic and self-contained: code, tests and docs name no application that
  uses the library, and point to no section of the local `PLAN.md`.
- The application may pass in its `ClientSession`; without one, the library creates its own and
  closes it in `close()` or on leaving `async with`. The library never closes a session it was
  given, never follows a redirect and never reads a response without a size cap.
- No blocking call in async code.
- Fixed sets of string values are `StrEnum`s, not bare strings or `Literal` types.
- Use `isinstance` where it is the clearest check, such as the type of one value. Prefer
  something else where it reads better: separate `except` clauses for exceptions, attributes
  the object already has (`PyJWK.key_type`, the JWK's `crv`) instead of checking library
  classes, enum conversion for configured values, and `match` with mapping and class
  patterns for the shape of a JSON object. Untrusted input is always type-checked at runtime.
- Which condition raises which error class is public API: changing it is a breaking change.
- Coverage stays at 100% branch. A `# pragma: no cover`, `# ty: ignore[rule]` or `# noqa` needs a
  reason on the same line.
- The lint rules ignored in `pyproject.toml` each carry their reason. Add one only with a reason.
- GitHub Actions are pinned by commit hash, with the version as a comment.
- The `lowest` CI job proves the dependency lower bounds; raise a bound only when that job
  needs it.
- Abstract only when the abstraction is simpler than its callers. Extract a private helper
  when it names a protocol concept, is reused, narrows a type or needs its own explanation.
- Test observable behaviour, not choices of the implementation or of the standard library.
- Add to the public API (a class, a property, an error, a reason code, a policy field) only
  for a concrete consumer need.
- The session mock contract (`docs/protocol-behavior.md`, rule 29) is a public guarantee:
  use no other part of aiohttp's session or response API.

## Conformance

`tests/conformance/` runs the OpenID Foundation's relying party tests against the library,
with their suite in Docker; the docstring of `run.py` says how to start it. It runs before every
release and not in CI. For a change to the protocol behaviour, run it locally or start the
OpenID conformance workflow for the branch: `gh workflow run conformance.yaml --ref <branch>`.

## Releasing

Set `version` in `pyproject.toml`, run `uv lock` (CI installs with the lock file locked),
merge, then push the tag `v<version>`.

The tag is annotated, and its message is the release notes in Markdown. For a
pre-release, a sentence or two on what changed is enough. A full release lists its
breaking changes with what a caller has to change, then what was added and fixed. There is
no changelog file, and the notes are not generated from pull requests. Create it with
`git tag -a --cleanup=verbatim -F notes.md v<version>`: git's default cleanup deletes
lines that start with `#`, which are the Markdown headings. The workflow refuses a
lightweight tag or an empty message. The release
workflow tests and builds, and runs the OpenID conformance suite. It then signs the files
with sigstore and attaches them to a draft GitHub release, waits for the maintainer's
approval in the `pypi` environment, uploads to PyPI through trusted publishing (there is no
API token), and only then publishes the GitHub release.

Releases are immutable: once published, the files and the tag of a release can never change,
and the tag name can never be used again. A run that fails before the PyPI upload can be
undone by deleting the draft release and the tag.

Until the relying party is complete, releases are pre-releases of `0.0.1` (`0.0.1a1`, ...).
The first full release is `0.0.1`.

# aiooidc

An async Python library for OpenID Connect built on aiohttp.

> **Status: not usable yet.** The repository holds the project setup only. The first release
> will be the relying party (`aiooidc.rp`): signing users in with an external OpenID Connect
> provider, on an aiohttp `ClientSession` that the application passes in.

## Development

The project uses [uv](https://docs.astral.sh/uv/).

```sh
uv sync                  # create .venv with the development tools
uv run pytest            # tests; fails below 100% branch coverage
uv run ruff check .      # lint
uv run ruff format .     # format
uv run ty check          # type check
```

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

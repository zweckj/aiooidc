"""Run the OpenID Foundation's relying party tests against the library.

Start the suite, run the plans, stop the suite:

    docker compose -f tests/conformance/compose.yml up -d
    uv run python -m tests.conformance.run
    docker compose -f tests/conformance/compose.yml down

The suite plays the provider, one per test module, and this program the application:
it signs in through the public API with the default policy. A module only counts as
passed when the suite accepts it and the library ended the sign-in as EXPECTED says,
since a refusal for the wrong reason would satisfy the suite too.
"""

import argparse
import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import StrEnum
import json
import logging
from pathlib import Path
import secrets
import ssl
import sys
import time
from typing import Any, Final, override

from aiohttp import ClientError, ClientSession, ClientTimeout, TCPConnector
from yarl import URL

from aiooidc.rp import (
    IdTokenErrorReason,
    OidcDiscoveryError,
    OidcError,
    OidcIdTokenError,
    RelyingParty,
    SignIn,
    generate_code_verifier,
)

HOST: Final = "localhost.emobix.co.uk"
PORT: Final = 8443
API: Final = URL(f"https://{HOST}:{PORT}/api/")
REDIRECT_URI: Final = "https://app.example.com/auth/callback"
READY_TIMEOUT: Final = 90
# Refusal modules wait 5 seconds for a request that must not come.
MODULE_TIMEOUT: Final = 20
CONCURRENT_MODULES: Final = 12


class Verdict(StrEnum):
    """The results of a finished module that the certification program accepts."""

    PASSED = "PASSED"
    REVIEW = "REVIEW"
    WARNING = "WARNING"
    SKIPPED = "SKIPPED"


class ModuleState(StrEnum):
    """The states of a module that the runner waits for."""

    WAITING = "WAITING"
    FINISHED = "FINISHED"
    INTERRUPTED = "INTERRUPTED"


class Objection(StrEnum):
    """The results of a log entry that say what the suite objected to."""

    FAILURE = "FAILURE"
    WARNING = "WARNING"
    INTERRUPTED = "INTERRUPTED"


# What the suite's result is when the runner could not get one.
NO_VERDICT: Final = "no result"

SIGNED_IN: Final = "signed in"

# How the library has to end each module: signed in, the reason of the
# OidcIdTokenError, or the name of another error class.
EXPECTED: Final[dict[str, str]] = {
    "oidcc-client-test": SIGNED_IN,
    "oidcc-client-test-aggregated-claims": SIGNED_IN,
    "oidcc-client-test-client-secret-basic": SIGNED_IN,
    "oidcc-client-test-discovery-issuer-mismatch": OidcDiscoveryError.__name__,
    "oidcc-client-test-discovery-jwks-uri-keys": SIGNED_IN,
    "oidcc-client-test-discovery-openid-config": SIGNED_IN,
    # Refusing an unsigned ID token is allowed: the suite reports SKIPPED.
    "oidcc-client-test-idtoken-sig-none": IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED,
    "oidcc-client-test-idtoken-sig-rs256": SIGNED_IN,
    "oidcc-client-test-invalid-aud": IdTokenErrorReason.INVALID_AUDIENCE,
    "oidcc-client-test-invalid-iss": IdTokenErrorReason.ISSUER_MISMATCH,
    "oidcc-client-test-invalid-sig-es256": IdTokenErrorReason.INVALID_SIGNATURE,
    "oidcc-client-test-invalid-sig-hs256": IdTokenErrorReason.ALGORITHM_NOT_ACCEPTED,
    "oidcc-client-test-invalid-sig-rs256": IdTokenErrorReason.INVALID_SIGNATURE,
    # The suite allows trying every key; the library does not guess.
    "oidcc-client-test-kid-absent-multiple-jwks": IdTokenErrorReason.UNKNOWN_KEY,
    "oidcc-client-test-kid-absent-single-jwks": SIGNED_IN,
    "oidcc-client-test-missing-aud": IdTokenErrorReason.MISSING_CLAIM,
    "oidcc-client-test-missing-iat": IdTokenErrorReason.MISSING_CLAIM,
    "oidcc-client-test-missing-sub": IdTokenErrorReason.MISSING_CLAIM,
    "oidcc-client-test-nonce-invalid": IdTokenErrorReason.NONCE_MISMATCH,
    "oidcc-client-test-refresh-token": SIGNED_IN,
    "oidcc-client-test-refresh-token-invalid-issuer": (
        IdTokenErrorReason.ISSUER_MISMATCH
    ),
    "oidcc-client-test-refresh-token-invalid-sub": IdTokenErrorReason.SUBJECT_CHANGED,
    "oidcc-client-test-scope-userinfo-claims": SIGNED_IN,
    "oidcc-client-test-signing-key-rotation": SIGNED_IN,
    "oidcc-client-test-signing-key-rotation-just-before-signing": SIGNED_IN,
    "oidcc-client-test-userinfo-bearer-header": SIGNED_IN,
    "oidcc-client-test-userinfo-invalid-sub": (
        IdTokenErrorReason.USERINFO_SUBJECT_MISMATCH
    ),
}

# Modules of the comprehensive plan for features the library does not have.
UNSUPPORTED: Final[dict[str, str]] = {
    "oidcc-client-test-discovery-webfinger-acct": "WebFinger",
    "oidcc-client-test-discovery-webfinger-url": "WebFinger",
    "oidcc-client-test-distributed-claims": "distributed claims",
    "oidcc-client-test-userinfo-bearer-body": "access token in the request body",
    "oidcc-client-test-userinfo-signed": "signed UserInfo",
}


@dataclass(frozen=True, slots=True)
class Plan:
    """A test plan of the suite, and the variant of it to run."""

    title: str
    name: str
    variant: dict[str, str] = field(default_factory=dict)


_CODE_FLOW: Final = {"response_type": "code", "response_mode": "default"}
_BASIC_AUTH: Final = {"client_auth_type": "client_secret_basic"}

PLANS: Final = (
    # The two certification profiles the library is made for. Each plan fixes
    # part of the variant itself, and the suite refuses to have that repeated.
    Plan("Basic RP", "oidcc-client-basic-certification-test-plan"),
    Plan(
        "Config RP",
        "oidcc-client-config-certification-test-plan",
        {**_BASIC_AUTH, "response_mode": "default"},
    ),
    # Not part of the certification program.
    Plan(
        "Refresh token",
        "oidcc-client-refreshtoken-test-plan",
        {**_BASIC_AUTH, **_CODE_FLOW},
    ),
    Plan(
        "Comprehensive, client_secret_post",
        "oidcc-client-test-plan",
        {"client_auth_type": "client_secret_post", **_CODE_FLOW},
    ),
    Plan(
        "Comprehensive, public client",
        "oidcc-client-test-plan",
        {"client_auth_type": "none", **_CODE_FLOW},
    ),
)


@dataclass(frozen=True, slots=True)
class Result:
    """How one module ended, for the suite and for the library."""

    module: str
    suite: str
    library: str
    problems: tuple[str, ...]
    log: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return if the suite accepts it and the library ended it as expected."""
        return self.suite in set(Verdict) and self.library == EXPECTED.get(self.module)


@dataclass(frozen=True, slots=True)
class PlanRun:
    """The results of a plan, and the modules left out of it with the reason."""

    title: str
    results: list[Result]
    left_out: list[tuple[str, str]]


# The log lines of the module the current task runs.
_module_log: ContextVar[list[str]] = ContextVar("_module_log")


class _ModuleLogHandler(logging.Handler):
    """Collect log records per module, though modules run side by side."""

    @override
    def emit(self, record: logging.LogRecord) -> None:
        if (lines := _module_log.get(None)) is not None:
            lines.append(self.format(record))


_LOGGER = logging.getLogger("aiooidc.conformance")


class Application:
    """An application that signs a user in, as the README describes it."""

    def __init__(self, session: ClientSession, rp: RelyingParty) -> None:
        """Initialize the application."""
        self._session = session
        self._rp = rp

    async def run(self, module: str) -> None:
        """Do what the module asks of the application."""
        match module:
            case "oidcc-client-test-discovery-openid-config":
                # The module is over once the discovery document was fetched.
                await self._rp.metadata()
            case "oidcc-client-test-discovery-jwks-uri-keys":
                # Over once the key set was fetched.
                await self._sign_in()
            case "oidcc-client-test-signing-key-rotation":
                # The keys change between the two sign-ins.
                await self._userinfo(await self._sign_in())
                await self._userinfo(await self._sign_in())
            case "oidcc-client-test-scope-userinfo-claims":
                userinfo = await self._userinfo(await self._sign_in())
                if "email" not in userinfo:
                    raise RuntimeError("Userinfo lacks the claims of the email scope")
            case _ if module.startswith("oidcc-client-test-refresh-token"):
                await self._refresh(await self._sign_in())
            case _:
                await self._userinfo(await self._sign_in())

    async def _sign_in(self) -> SignIn:
        """Send the browser to the provider and complete the sign-in."""
        state = secrets.token_urlsafe()
        nonce = secrets.token_urlsafe()
        verifier = generate_code_verifier()
        url = await self._rp.authorization_url(
            redirect_uri=REDIRECT_URI,
            state=state,
            nonce=nonce,
            code_verifier=verifier,
        )
        # The browser: the suite signs the user in without asking anything.
        async with self._session.get(
            URL(url, encoded=True), allow_redirects=False
        ) as response:
            if "Location" not in response.headers:
                raise RuntimeError(
                    f"The suite did not send the browser back: {response.status}"
                    f" {(await response.text())[:300]}"
                )
            callback = URL(response.headers["Location"])
        _LOGGER.info("The browser came back to %s", callback.with_query(None))
        result = await self._rp.complete_sign_in(
            callback.query,
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            redirect_uri=REDIRECT_URI,
        )
        _LOGGER.info("ID token accepted, claims: %s", json.dumps(result.claims))
        return result

    async def _userinfo(
        self, sign_in: SignIn, token: str | None = None
    ) -> dict[str, Any]:
        """Return the userinfo of the signed-in user."""
        userinfo = await self._rp.userinfo(
            token or sign_in.tokens.access_token, subject=sign_in.claims["sub"]
        )
        if userinfo is None:
            raise RuntimeError("The suite announced no userinfo endpoint")
        _LOGGER.info("Userinfo accepted: %s", json.dumps(userinfo))
        return userinfo

    async def _refresh(self, sign_in: SignIn) -> None:
        """Refresh the tokens, and use the new access token."""
        if sign_in.tokens.refresh_token is None:
            raise RuntimeError("The suite issued no refresh token")
        tokens = await self._rp.refresh(sign_in.tokens.refresh_token)
        if tokens.id_token is None:
            raise RuntimeError("The suite issued no ID token on refresh")
        await self._rp.verify_id_token(
            tokens.id_token,
            original_claims=sign_in.claims,
            access_token=tokens.access_token,
        )
        _LOGGER.info("Refreshed ID token accepted")
        await self._userinfo(sign_in, tokens.access_token)


async def until_ready[T](attempt: Callable[[], Awaitable[T]]) -> T:
    """Repeat an attempt to reach the suite, which takes a while to start."""
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        try:
            return await attempt()
        # A refused connection, a failed handshake and a timeout are OSErrors.
        except (OSError, ClientError, RuntimeError):
            if time.monotonic() > deadline:
                raise
        await asyncio.sleep(1)


class Suite:
    """The API of the conformance suite."""

    def __init__(self, session: ClientSession) -> None:
        """Initialize the client."""
        self._session = session

    async def _call(
        self, method: str, path: str, *, body: Any = None, **query: str
    ) -> Any:
        """Call the API and return its JSON."""
        async with self._session.request(
            method,
            API.join(URL(path)).with_query(query),
            json=body,
            # The suite asks for it on a POST without a body as well.
            headers={"Content-Type": "application/json"},
        ) as response:
            if response.status not in {200, 201}:
                raise RuntimeError(
                    f"{method} {path}: {response.status}"
                    f" {(await response.text())[:300]}"
                )
            return await response.json()

    async def version(self) -> str:
        """Return the version of the suite."""
        return str((await self._call("GET", "server"))["version"])

    async def create_plan(self, plan: Plan, client: Mapping[str, str]) -> Any:
        """Create a test plan for one client."""
        variant = {
            "client_registration": "static_client",
            "request_type": "plain_http_request",
            **plan.variant,
        }
        return await self._call(
            "POST",
            "plan",
            body={"description": "aiooidc", "client": dict(client)},
            planName=plan.name,
            variant=json.dumps(variant),
        )

    async def start(self, plan_id: str, module: Any) -> tuple[str, str]:
        """Start a module; return its id and the issuer it plays."""
        query = {"plan": plan_id, "test": module["testModule"]}
        if module.get("variant"):
            query["variant"] = json.dumps(module["variant"])
        module_id = (await self._call("POST", "runner", **query))["id"]
        await self.wait_for(module_id, ModuleState.WAITING)
        exposed = (await self._call("GET", f"runner/{module_id}"))["exposed"]
        return str(module_id), str(exposed["issuer"])

    async def wait_for(self, module_id: str, state: ModuleState) -> None:
        """Wait until a module is in a state, or was interrupted."""
        async with asyncio.timeout(MODULE_TIMEOUT):
            while True:
                answer = await self._call(
                    "GET",
                    f"runner/{module_id}/wait-state",
                    states=f"{state},{ModuleState.INTERRUPTED}",
                    timeoutMs="10000",
                )
                if answer.get("state"):
                    return

    async def result(self, module_id: str) -> tuple[str, tuple[str, ...]]:
        """Return the result of a finished module, and what the suite objected to."""
        info = await self._call("GET", f"info/{module_id}")
        problems = tuple(
            f"{entry['result']}: {entry.get('src')}: {entry.get('msg')}"
            for entry in await self._call("GET", f"log/{module_id}")
            if entry.get("result") in set(Objection)
        )
        if info["status"] != ModuleState.FINISHED:
            return str(info["status"]), problems
        return str(info["result"]), problems


async def run_module(
    session: ClientSession,
    suite: Suite,
    module: Any,
    *,
    plan_id: str,
    client: Mapping[str, str],
) -> tuple[str, str, tuple[str, ...]]:
    """Run one module with a relying party of its own.

    Return its result, how the library ended it and what the suite objected to.
    """
    module_id, issuer = await suite.start(plan_id, module)
    name = module["testModule"]
    _LOGGER.info("Module %s (%s), issuer %s", name, module_id, issuer)
    rp = RelyingParty(
        issuer=issuer,
        client_id=client["client_id"],
        client_secret=client.get("client_secret"),
        scopes=("openid", "profile", "email"),
        session=session,
    )
    try:
        await Application(session, rp).run(name)
    except OidcIdTokenError as err:
        library = str(err.reason)
        _LOGGER.info("Refused, %s: %s", library, err)
    except OidcError as err:
        library = type(err).__name__
        _LOGGER.info("Refused, %s: %s", library, err)
    except RuntimeError as err:
        library = f"harness: {err}"
    else:
        library = SIGNED_IN
        _LOGGER.info("Completed")
    try:
        await suite.wait_for(module_id, ModuleState.FINISHED)
    except TimeoutError:
        _LOGGER.info("The module did not finish")
    verdict, problems = await suite.result(module_id)
    return verdict, library, problems


def why_left_out(module: str, client: Mapping[str, str]) -> str | None:
    """Return why a module can't be run for a client, or None to run it."""
    # Always client_secret_basic.
    if (
        module == "oidcc-client-test-client-secret-basic"
        and "client_secret" not in client
    ):
        return "a public client has no secret"
    return UNSUPPORTED.get(module)


async def run_plan(
    session: ClientSession, suite: Suite, plan: Plan, slots: asyncio.Semaphore
) -> PlanRun:
    """Run every module of a plan that the library has the feature for."""
    client = {"client_id": "aiooidc", "redirect_uri": REDIRECT_URI}
    if plan.variant.get("client_auth_type") != "none":
        # With characters that client_secret_basic has to encode.
        client["client_secret"] = f"{secrets.token_urlsafe(32)}+/%: &"
    created = await suite.create_plan(plan, client)

    async def run(module: Any) -> Result:
        log: list[str] = []
        _module_log.set(log)
        async with slots:
            try:
                verdict, library, problems = await run_module(
                    session, suite, module, plan_id=created["id"], client=client
                )
            # One module that breaks must not cost the results of the others.
            except (TimeoutError, ClientError, RuntimeError) as err:
                _LOGGER.info("The run of the module broke", exc_info=err)
                verdict, problems = NO_VERDICT, ()
                library = f"harness: {type(err).__name__}: {err}"
        return Result(module["testModule"], verdict, library, problems, tuple(log))

    to_run: list[Any] = []
    left_out: list[tuple[str, str]] = []
    for module in created["modules"]:
        name = module["testModule"]
        if (reason := why_left_out(name, client)) is None:
            to_run.append(module)
        else:
            left_out.append((name, reason))
    results = await asyncio.gather(*(run(module) for module in to_run))
    return PlanRun(plan.title, results, left_out)


async def suite_tls() -> ssl.SSLContext:
    """Return a TLS context that trusts exactly the certificate of the local suite.

    It is self-signed and does not name its host, so the host is not checked.
    """
    certificate = await asyncio.to_thread(
        ssl.get_server_certificate, (HOST, PORT), timeout=5
    )
    context = ssl.create_default_context(cadata=certificate)
    context.check_hostname = False
    return context


async def run_all() -> list[PlanRun]:
    """Run every plan."""
    async with ClientSession(
        connector=TCPConnector(ssl=await until_ready(suite_tls)),
        timeout=ClientTimeout(total=30),
    ) as session:
        suite = Suite(session)
        version = await until_ready(suite.version)
        sys.stdout.write(f"Conformance suite {version}\n")
        slots = asyncio.Semaphore(CONCURRENT_MODULES)
        return await asyncio.gather(
            *(run_plan(session, suite, plan, slots) for plan in PLANS)
        )


def report(runs: list[PlanRun]) -> bool:
    """Print the results; return if every module that was run passed."""
    for run in runs:
        sys.stdout.write(f"\n{run.title}\n")
        for result in run.results:
            mark = "ok  " if result.passed else "FAIL"
            name = result.module.removeprefix("oidcc-client-")
            sys.stdout.write(f"  {mark} {name:48} {result.suite:12} {result.library}\n")
            if not result.passed:
                expected = EXPECTED.get(result.module, "unknown, add it to EXPECTED")
                sys.stdout.write(f"       expected: {expected}\n")
            for problem in result.problems:
                sys.stdout.write(f"       {problem}\n")
        for module, reason in run.left_out:
            name = module.removeprefix("oidcc-client-")
            sys.stdout.write(f"  --   {name:48} {'not run':12} {reason}\n")
    results = [result for run in runs for result in run.results]
    passed = sum(result.passed for result in results)
    left_out = sum(len(run.left_out) for run in runs)
    sys.stdout.write(
        f"\n{passed} of {len(results)} modules passed, {left_out} not run\n"
    )
    return passed == len(results)


def write_logs(runs: list[PlanRun], directory: Path) -> None:
    """Write the log of each module, named as a certification package wants it."""
    for run in runs:
        folder = directory / run.title.lower().replace(", ", "-").replace(" ", "-")
        folder.mkdir(parents=True, exist_ok=True)
        for result in run.results:
            (folder / f"{result.module}.log").write_text("\n".join(result.log) + "\n")


def write_summary(runs: list[PlanRun], path: Path) -> None:
    """Append the results to a file as Markdown, one table per plan."""

    def row(*cells: str) -> str:
        escaped = (" ".join(cell.split()).replace("|", "\\|") for cell in cells)
        return f"| {' | '.join(escaped)} |"

    results = [result for run in runs for result in run.results]
    passed = sum(result.passed for result in results)
    left_out = sum(len(run.left_out) for run in runs)
    lines = [
        "## OpenID conformance",
        "",
        f"{passed} of {len(results)} modules passed, {left_out} not run",
    ]
    for run in runs:
        lines += ["", f"### {run.title}", ""]
        lines += [row("", "Module", "Suite", "Library", "Notes"), row(*["---"] * 5)]
        for result in run.results:
            notes = list(result.problems)
            if not result.passed:
                expected = EXPECTED.get(result.module, "unknown, add it to EXPECTED")
                notes.insert(0, f"expected: {expected}")
            mark = "✅" if result.passed else "❌"
            lines.append(
                row(mark, result.module, result.suite, result.library, "; ".join(notes))
            )
        lines += [row("⏭️", name, "not run", "", why) for name, why in run.left_out]
    with path.open("a", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")


def main() -> int:
    """Run the plans and return the exit status."""
    parser = argparse.ArgumentParser(description="Run the OpenID conformance plans.")
    parser.add_argument("--logs", type=Path, help="write one log per module here")
    parser.add_argument("--summary", type=Path, help="append Markdown tables here")
    arguments = parser.parse_args()

    handler = _ModuleLogHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    logger = logging.getLogger("aiooidc")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)

    runs = asyncio.run(run_all())
    if arguments.logs is not None:
        write_logs(runs, arguments.logs)
    if arguments.summary is not None:
        write_summary(runs, arguments.summary)
    return 0 if report(runs) else 1


if __name__ == "__main__":
    sys.exit(main())

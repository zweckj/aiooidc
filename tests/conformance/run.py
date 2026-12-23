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
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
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

# The results the certification program accepts; FAILED and INTERRUPTED are not.
ACCEPTED: Final = frozenset({"PASSED", "REVIEW", "WARNING", "SKIPPED"})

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

    plan: str
    module: str
    suite: str
    library: str
    problems: tuple[str, ...]
    log: tuple[str, ...]

    @property
    def passed(self) -> bool:
        """Return if the suite accepts it and the library ended it as expected."""
        return self.suite in ACCEPTED and self.library == EXPECTED[self.module]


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

    async def wait_until_ready(self) -> str:
        """Wait for the suite to start, and return its version."""
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            try:
                return str((await self._call("GET", "server"))["version"])
            except (ClientError, RuntimeError):
                if time.monotonic() > deadline:
                    raise
            await asyncio.sleep(1)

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
        await self.wait_for(module_id, "WAITING")
        exposed = (await self._call("GET", f"runner/{module_id}"))["exposed"]
        return str(module_id), str(exposed["issuer"])

    async def wait_for(self, module_id: str, state: str) -> None:
        """Wait until a module is in a state, or was interrupted."""
        async with asyncio.timeout(MODULE_TIMEOUT):
            while True:
                answer = await self._call(
                    "GET",
                    f"runner/{module_id}/wait-state",
                    states=f"{state},INTERRUPTED",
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
            if entry.get("result") in {"FAILURE", "WARNING", "INTERRUPTED"}
        )
        if info["status"] != "FINISHED":
            return str(info["status"]), problems
        return str(info["result"]), problems


async def run_module(
    session: ClientSession,
    suite: Suite,
    plan: Plan,
    module: Any,
    *,
    plan_id: str,
    client: Mapping[str, str],
) -> Result:
    """Run one module with a relying party of its own."""
    log: list[str] = []
    _module_log.set(log)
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
        await suite.wait_for(module_id, "FINISHED")
    except TimeoutError:
        _LOGGER.info("The module did not finish")
    verdict, problems = await suite.result(module_id)
    return Result(plan.title, name, verdict, library, problems, tuple(log))


async def run_plan(
    session: ClientSession, suite: Suite, plan: Plan, slots: asyncio.Semaphore
) -> list[Result]:
    """Run every module of a plan that the library has the feature for."""
    client = {"client_id": "aiooidc", "redirect_uri": REDIRECT_URI}
    if plan.variant.get("client_auth_type") != "none":
        # With characters that client_secret_basic has to encode.
        client["client_secret"] = f"{secrets.token_urlsafe(32)}+/%: &"
    created = await suite.create_plan(plan, client)

    async def run(module: Any) -> Result:
        async with slots:
            return await run_module(
                session, suite, plan, module, plan_id=created["id"], client=client
            )

    return await asyncio.gather(
        *(
            run(module)
            for module in created["modules"]
            if module["testModule"] not in UNSUPPORTED
            # Always client_secret_basic, which a public client has no secret for.
            and not (
                "client_secret" not in client
                and module["testModule"] == "oidcc-client-test-client-secret-basic"
            )
        )
    )


def suite_tls() -> ssl.SSLContext:
    """Return a TLS context that trusts exactly the certificate of the local suite.

    It is self-signed and does not name its host, so the host is not checked.
    """
    context = ssl.create_default_context(
        cadata=ssl.get_server_certificate((HOST, PORT))
    )
    context.check_hostname = False
    return context


async def run_all() -> list[Result]:
    """Run every plan."""
    async with ClientSession(
        connector=TCPConnector(ssl=await asyncio.to_thread(suite_tls)),
        timeout=ClientTimeout(total=30),
    ) as session:
        suite = Suite(session)
        version = await suite.wait_until_ready()
        sys.stdout.write(f"Conformance suite {version}\n")
        slots = asyncio.Semaphore(CONCURRENT_MODULES)
        plans = await asyncio.gather(
            *(run_plan(session, suite, plan, slots) for plan in PLANS)
        )
    return [result for results in plans for result in results]


def report(results: list[Result]) -> bool:
    """Print the results; return if every module passed."""
    plan = ""
    for result in results:
        if result.plan != plan:
            plan = result.plan
            sys.stdout.write(f"\n{plan}\n")
        mark = "ok  " if result.passed else "FAIL"
        name = result.module.removeprefix("oidcc-client-")
        sys.stdout.write(f"  {mark} {name:48} {result.suite:12} {result.library}\n")
        if not result.passed:
            sys.stdout.write(f"       expected: {EXPECTED[result.module]}\n")
        for problem in result.problems:
            sys.stdout.write(f"       {problem}\n")
    passed = sum(result.passed for result in results)
    sys.stdout.write(f"\n{passed} of {len(results)} modules passed\n")
    return passed == len(results)


def write_logs(results: list[Result], directory: Path) -> None:
    """Write the log of each module, named as a certification package wants it."""
    for result in results:
        folder = directory / result.plan.lower().replace(", ", "-").replace(" ", "-")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{result.module}.log").write_text("\n".join(result.log) + "\n")


def main() -> int:
    """Run the plans and return the exit status."""
    parser = argparse.ArgumentParser(description="Run the OpenID conformance plans.")
    parser.add_argument("--logs", type=Path, help="write one log per module here")
    arguments = parser.parse_args()

    handler = _ModuleLogHandler()
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    logger = logging.getLogger("aiooidc")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)

    results = asyncio.run(run_all())
    if arguments.logs is not None:
        write_logs(results, arguments.logs)
    return 0 if report(results) else 1


if __name__ == "__main__":
    sys.exit(main())

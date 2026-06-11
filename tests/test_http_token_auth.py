import pytest
from hamcrest import assert_that, contains_string, equal_to
from hypothesis import given
from hypothesis import strategies as st
from quart import Quart

from quart_httpauth import HTTPTokenAuth


def _app(auth, path="/orbit"):
    app = Quart(__name__)

    @app.route(path)
    @auth.login_required
    async def view():
        return f"pilot:{auth.current_user()}"

    return app


@pytest.mark.parametrize("style", ["sync", "async"])
async def test_grants_access_with_a_valid_bearer_token(style):
    auth = HTTPTokenAuth(scheme="Bearer")
    registry = {"sk-7Q!zephyr": "amelia"}
    if style == "sync":

        @auth.verify_token
        def verify(token):
            return registry.get(token)

    else:

        @auth.verify_token
        async def verify(token):
            return registry.get(token)

    client = _app(auth).test_client()
    response = await client.get(
        "/orbit", headers={"Authorization": "Bearer sk-7Q!zephyr"}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("pilot:amelia"),
        "a recognised bearer token must resolve to its user",
    )


async def test_rejects_an_unknown_bearer_token_with_401():
    auth = HTTPTokenAuth(scheme="Bearer")

    @auth.verify_token
    async def verify(token):
        return "yuri" if token == "the-only-good-token" else None

    client = _app(auth).test_client()
    response = await client.get(
        "/orbit", headers={"Authorization": "Bearer counterfeit-9000"}
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "an unrecognised token must be rejected with status 401",
    )


async def test_reads_the_whole_value_of_a_custom_header_as_the_token():
    auth = HTTPTokenAuth(header="X-API-Key")
    seen = {}

    @auth.verify_token
    async def verify(token):
        seen["token"] = token
        return "valentina"

    client = _app(auth).test_client()
    await client.get("/orbit", headers={"X-API-Key": "raw whole value 42"})
    assert_that(
        seen.get("token"),
        equal_to("raw whole value 42"),
        "a custom header must pass its entire value as the token",
    )


async def test_challenges_a_request_missing_the_token_with_401():
    auth = HTTPTokenAuth(scheme="Bearer", realm="Launch Control")

    @auth.verify_token
    async def verify(token):
        return None

    client = _app(auth).test_client()
    response = await client.get("/orbit")
    assert_that(
        response.status_code,
        equal_to(401),
        "a request with no token at all must be challenged",
    )


async def test_advertises_the_bearer_scheme_and_realm_in_the_challenge():
    auth = HTTPTokenAuth(scheme="Bearer", realm="Launch Control")

    @auth.verify_token
    async def verify(token):
        return None

    client = _app(auth).test_client()
    response = await client.get("/orbit")
    assert_that(
        response.headers.get("WWW-Authenticate"),
        equal_to('Bearer realm="Launch Control"'),
        "the challenge must name the configured scheme and realm",
    )


async def test_ignores_a_token_sent_under_the_wrong_scheme():
    auth = HTTPTokenAuth(scheme="Bearer")

    @auth.verify_token
    async def verify(token):
        return "should-not-happen"

    client = _app(auth).test_client()
    response = await client.get(
        "/orbit", headers={"Authorization": "Basic c29tZTpvbmU="}
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "a token under a foreign scheme must not authenticate",
    )


async def test_grants_role_protected_access_to_an_authorized_token():
    auth = HTTPTokenAuth(scheme="Bearer")

    @auth.verify_token
    async def verify(token):
        return "commander" if token == "fly-me-1969" else None

    @auth.get_user_roles
    async def roles(user):
        return "astronaut"

    app = Quart(__name__)

    @app.route("/hatch")
    @auth.login_required(role="astronaut")
    async def hatch():
        return "open"

    client = app.test_client()
    response = await client.get(
        "/hatch", headers={"Authorization": "Bearer fly-me-1969"}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body, equal_to("open"), "a token holding the required role must reach the view"
    )


async def test_emits_a_custom_header_name_in_the_challenge_via_error_handler():
    auth = HTTPTokenAuth(scheme="Bearer")

    @auth.verify_token
    async def verify(token):
        return None

    @auth.error_handler
    async def on_error(status):
        return "nope", status, {"X-Reason": "absent-token"}

    client = _app(auth).test_client()
    response = await client.get("/orbit")
    assert_that(
        response.headers.get("X-Reason"),
        equal_to("absent-token"),
        "a custom error handler may add headers to the challenge",
    )


@given(token=st.text(min_size=1).filter(lambda s: "\n" not in s and "\r" not in s))
async def test_challenges_every_request_lacking_the_configured_header(token):
    auth = HTTPTokenAuth(header="X-Gate-Key")

    @auth.verify_token
    async def verify(value):
        return value

    app = Quart(__name__)

    @app.route("/gate")
    @auth.login_required
    async def gate():
        return "in"

    client = app.test_client()
    response = await client.get("/gate", headers={"X-Wrong-Header": token})
    assert_that(
        response.headers.get("WWW-Authenticate", ""),
        contains_string("realm"),
        "any request without the configured header must be challenged",
    )

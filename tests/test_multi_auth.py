import pytest
from hamcrest import assert_that, contains_string, equal_to
from quart import Quart

from quart_httpauth import HTTPBasicAuth, HTTPMultiAuth, HTTPTokenAuth, MultiAuth
from tests.fakes import basic_header


def _app(multi, path="/gallery"):
    app = Quart(__name__)

    @app.route(path)
    @multi.login_required
    async def view():
        return f"viewer:{multi.current_user()}"

    return app


async def test_selects_basic_when_the_request_carries_basic_credentials():
    basic = HTTPBasicAuth()

    @basic.verify_password
    async def verify_password(user, password):
        return user if (user, password) == ("monet", "waterlilies") else None

    token = HTTPTokenAuth(scheme="Bearer")

    @token.verify_token
    async def verify_token(value):
        return None

    client = _app(MultiAuth(basic, token)).test_client()
    response = await client.get(
        "/gallery", headers={"Authorization": basic_header("monet", "waterlilies")}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("viewer:monet"),
        "the basic scheme must be chosen for basic credentials",
    )


async def test_falls_through_to_the_token_scheme_for_a_bearer_request():
    basic = HTTPBasicAuth()

    @basic.verify_password
    async def verify_password(user, password):
        return None

    token = HTTPTokenAuth(scheme="Bearer")

    @token.verify_token
    async def verify_token(value):
        return "rodin" if value == "bronze-thinker" else None

    client = _app(MultiAuth(basic, token)).test_client()
    response = await client.get(
        "/gallery", headers={"Authorization": "Bearer bronze-thinker"}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("viewer:rodin"),
        "a bearer request must fall through to the token scheme",
    )


async def test_challenges_with_401_when_no_scheme_matches():
    basic = HTTPBasicAuth()

    @basic.verify_password
    async def verify_password(user, password):
        return None

    token = HTTPTokenAuth(scheme="Bearer")

    @token.verify_token
    async def verify_token(value):
        return None

    client = _app(MultiAuth(basic, token)).test_client()
    response = await client.get("/gallery")
    assert_that(
        response.status_code,
        equal_to(401),
        "a request matching no configured scheme must be challenged",
    )


async def test_challenges_with_the_primary_schemes_header_when_unmatched():
    basic = HTTPBasicAuth(realm="Louvre")

    @basic.verify_password
    async def verify_password(user, password):
        return None

    token = HTTPTokenAuth(scheme="Bearer")

    @token.verify_token
    async def verify_token(value):
        return None

    client = _app(MultiAuth(basic, token)).test_client()
    response = await client.get("/gallery")
    assert_that(
        response.headers.get("WWW-Authenticate", ""),
        contains_string("Louvre"),
        "an unmatched request must fall back to the primary scheme's " "challenge",
    )


@pytest.mark.parametrize("style", ["sync", "async"])
async def test_resolves_the_current_user_through_either_callback_style(style):
    basic = HTTPBasicAuth()
    if style == "sync":

        @basic.verify_password
        def verify_password(user, password):
            return user if (user, password) == ("klimt", "the-kiss") else None

    else:

        @basic.verify_password
        async def verify_password(user, password):
            return user if (user, password) == ("klimt", "the-kiss") else None

    token = HTTPTokenAuth(scheme="Bearer")

    @token.verify_token
    async def verify_token(value):
        return None

    client = _app(MultiAuth(basic, token)).test_client()
    response = await client.get(
        "/gallery", headers={"Authorization": basic_header("klimt", "the-kiss")}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("viewer:klimt"),
        "current_user must be resolved regardless of callback style",
    )


async def test_exposes_the_friendly_alias_as_the_same_class():
    assert_that(
        HTTPMultiAuth,
        equal_to(MultiAuth),
        "HTTPMultiAuth must be an alias of MultiAuth",
    )

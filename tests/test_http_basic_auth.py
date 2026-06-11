import pytest
from hamcrest import assert_that, contains_string, equal_to, is_
from hypothesis import given
from hypothesis import strategies as st
from quart import Quart

from quart_httpauth import HTTPBasicAuth
from tests.fakes import basic_header, basic_header_from_bytes, live_get


def _app(auth):
    app = Quart(__name__)

    @app.route("/treasure")
    @auth.login_required
    async def treasure():
        return f"for {auth.current_user()}"

    return app


@pytest.mark.parametrize("style", ["sync", "async"])
async def test_grants_access_with_valid_credentials(style):
    auth = HTTPBasicAuth()
    vault = {"gríma": "w0rmtongue!"}
    if style == "sync":

        @auth.verify_password
        def verify(user, password):
            return user if vault.get(user) == password else None

    else:

        @auth.verify_password
        async def verify(user, password):
            return user if vault.get(user) == password else None

    client = _app(auth).test_client()
    response = await client.get(
        "/treasure", headers={"Authorization": basic_header("gríma", "w0rmtongue!")}
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("for gríma"),
        "valid credentials should reach the view as the current user",
    )


async def test_rejects_a_wrong_password_with_401():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return user if (user, password) == ("eowyn", "nazgûl-slayer") else None

    client = _app(auth).test_client()
    response = await client.get(
        "/treasure",
        headers={"Authorization": basic_header("eowyn", "not-the-password")},
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "an incorrect password must be rejected with status 401",
    )


async def test_challenges_an_anonymous_request_with_www_authenticate():
    auth = HTTPBasicAuth(realm="Mines of Moria")

    @auth.verify_password
    async def verify(user, password):
        return None

    client = _app(auth).test_client()
    response = await client.get("/treasure")
    assert_that(
        response.headers.get("WWW-Authenticate"),
        equal_to('Basic realm="Mines of Moria"'),
        "a request without credentials must be challenged with the realm",
    )


async def test_advertises_a_custom_scheme_in_the_challenge():
    auth = HTTPBasicAuth(scheme="X-Custom-Basic")

    @auth.verify_password
    async def verify(user, password):
        return None

    client = _app(auth).test_client()
    response = await client.get("/treasure")
    assert_that(
        response.headers.get("WWW-Authenticate"),
        contains_string("X-Custom-Basic"),
        "the custom scheme must appear in the WWW-Authenticate header",
    )


async def test_allows_anonymous_access_when_verify_returns_true_for_empty():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return True if user == "" else None

    client = _app(auth).test_client()
    response = await client.get("/treasure")
    assert_that(
        response.status_code,
        equal_to(200),
        "returning True for empty credentials must grant anonymous " "access",
    )


async def test_decodes_non_utf8_latin1_credentials():
    auth = HTTPBasicAuth()
    seen = {}

    @auth.verify_password
    async def verify(user, password):
        seen["password"] = password
        return user

    client = _app(auth).test_client()
    await client.get(
        "/treasure",
        headers={
            "Authorization": basic_header_from_bytes(
                "café".encode("latin-1") + b":" + "señor".encode("latin-1")
            )
        },
    )
    assert_that(
        seen.get("password"),
        equal_to("señor"),
        "a latin-1 only password must be decoded and delivered intact",
    )


async def test_rejects_malformed_base64_credentials_with_401():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return user or None

    client = _app(auth).test_client()
    response = await client.get(
        "/treasure", headers={"Authorization": "Basic !!!not-base64!!!"}
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "an undecodable base64 payload must be treated as no auth",
    )


async def test_reports_none_current_user_for_optional_anonymous_request():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return user or None

    app = Quart(__name__)

    @app.route("/lobby")
    @auth.login_required(optional=True)
    async def lobby():
        return "guest:%s" % (auth.current_user() is None)

    client = app.test_client()
    response = await client.get("/lobby")
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("guest:True"),
        "an optional route must see current_user as None when " "anonymous",
    )


async def test_enforces_a_required_role_with_403_for_outsiders():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return user if (user, password) == ("pippin", "second-breakfast") else None

    @auth.get_user_roles
    async def roles(user):
        return ["hobbit"]

    app = Quart(__name__)

    @app.route("/council")
    @auth.login_required(role="wizard")
    async def council():
        return "secret"

    client = app.test_client()
    response = await client.get(
        "/council",
        headers={"Authorization": basic_header("pippin", "second-breakfast")},
    )
    assert_that(
        response.status_code,
        equal_to(403),
        "a user lacking the required role must receive status 403",
    )


async def test_runs_a_custom_error_handler_on_failure():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return None

    @auth.error_handler
    async def on_error(status):
        return {"denied": status}, status

    client = _app(auth).test_client()
    response = await client.get("/treasure")
    payload = await response.get_json()
    assert_that(
        payload,
        equal_to({"denied": 401}),
        "the custom error handler payload must reach the client",
    )


async def test_lets_options_preflight_through_without_a_challenge():
    auth = HTTPBasicAuth()

    @auth.verify_password
    async def verify(user, password):
        return None

    app = Quart(__name__)

    @app.route("/cors", methods=["GET", "OPTIONS"])
    @auth.login_required
    async def cors():
        return "ok"

    client = app.test_client()
    response = await client.options("/cors")
    assert_that(
        response.status_code,
        is_(equal_to(200)),
        "an OPTIONS preflight must never be challenged for auth",
    )


@pytest.mark.deep
async def test_challenges_over_a_real_asgi_server_with_www_authenticate():
    auth = HTTPBasicAuth(realm="Citadel of Minas Tirith")

    @auth.verify_password
    async def verify(user, password):
        return None

    app = Quart(__name__)

    @app.route("/rampart")
    @auth.login_required
    async def rampart():
        return "held"

    response = await live_get(app, "/rampart", headers={})
    assert_that(
        response.headers.get("WWW-Authenticate"),
        equal_to('Basic realm="Citadel of Minas Tirith"'),
        "the challenge header must survive a real ASGI server round trip",
    )


@given(username=st.text(min_size=1).filter(lambda s: ":" not in s), password=st.text())
async def test_round_trips_any_basic_credential_pair(username, password):
    auth = HTTPBasicAuth()
    received = {}

    @auth.verify_password
    async def verify(user, pw):
        received["pair"] = (user, pw)
        return user or True

    client = _app(auth).test_client()
    await client.get(
        "/treasure", headers={"Authorization": basic_header(username, password)}
    )
    assert_that(
        received.get("pair"),
        equal_to((username, password)),
        "any encoded credential pair must parse back unchanged",
    )

import pytest
from hamcrest import assert_that, contains_string, equal_to, starts_with
from quart import Quart

from quart_httpauth import HTTPDigestAuth
from tests.fakes import digest_login


def _app(auth, password_callback, path="/crypt"):
    app = Quart(__name__)
    app.secret_key = "a-fixed-key-for-the-session-cookie"
    auth.get_password(password_callback)

    @app.route(path)
    @auth.login_required
    async def view():
        return f"entered:{auth.current_user()}"

    return app


@pytest.mark.parametrize("algorithm", ["MD5", "MD5-Sess"])
async def test_completes_a_full_challenge_response_round_trip(algorithm):
    auth = HTTPDigestAuth(algorithm=algorithm)

    def get_password(username):
        return "sesame-open!" if username == "aladdin" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(
        client, "/crypt", "aladdin", "sesame-open!", algorithm=algorithm
    )
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("entered:aladdin"),
        "a correct digest response must authenticate the user",
    )


async def test_authenticates_against_a_stored_ha1_when_use_ha1_pw_is_set():
    auth = HTTPDigestAuth(use_ha1_pw=True)
    ha1 = auth.generate_ha1("genie", "lamp-rubbing-99")

    def get_password(username):
        return ha1 if username == "genie" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(client, "/crypt", "genie", "lamp-rubbing-99")
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("entered:genie"),
        "a stored HA1 must verify the same as a plaintext password",
    )


async def test_rejects_a_response_built_on_a_foreign_nonce():
    auth = HTTPDigestAuth()

    def get_password(username):
        return "midnight-oil" if username == "scheherazade" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(
        client,
        "/crypt",
        "scheherazade",
        "midnight-oil",
        tamper_nonce="deadbeefdeadbeefdeadbeefdeadbeef",
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "a response computed over a foreign nonce must be rejected",
    )


async def test_rejects_a_response_carrying_a_foreign_opaque():
    auth = HTTPDigestAuth()

    def get_password(username):
        return "thousand-nights" if username == "sinbad" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(
        client,
        "/crypt",
        "sinbad",
        "thousand-nights",
        tamper_opaque="cafebabecafebabecafebabecafebabe",
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "a response carrying a foreign opaque must be rejected",
    )


async def test_rejects_a_tampered_digest_response_with_401():
    auth = HTTPDigestAuth()

    def get_password(username):
        return "flying-carpet" if username == "jasmine" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(
        client,
        "/crypt",
        "jasmine",
        "flying-carpet",
        tamper_response="00000000000000000000000000000000",
    )
    assert_that(
        response.status_code,
        equal_to(401),
        "a forged digest response must be rejected with status 401",
    )


async def test_challenges_an_anonymous_request_with_a_digest_header():
    auth = HTTPDigestAuth(realm="Cave of Wonders")

    def get_password(username):
        return None

    client = _app(auth, get_password).test_client()
    response = await client.get("/crypt")
    assert_that(
        response.headers.get("WWW-Authenticate", ""),
        starts_with('Digest realm="Cave of Wonders"'),
        "an anonymous request must receive a digest challenge with the realm",
    )


async def test_includes_a_fresh_nonce_in_every_challenge():
    auth = HTTPDigestAuth()

    def get_password(username):
        return None

    client = _app(auth, get_password).test_client()
    response = await client.get("/crypt")
    assert_that(
        response.headers.get("WWW-Authenticate", ""),
        contains_string("nonce="),
        "each digest challenge must carry a nonce for the client to use",
    )


async def test_uses_custom_nonce_storage_callbacks_for_the_round_trip():
    auth = HTTPDigestAuth()
    drawer = {}

    @auth.generate_nonce
    async def generate_nonce():
        drawer["nonce"] = "fixed-nonce-from-the-store"
        return drawer["nonce"]

    @auth.verify_nonce
    async def verify_nonce(nonce):
        return nonce == drawer.get("nonce")

    def get_password(username):
        return "abracadabra" if username == "cassim" else None

    client = _app(auth, get_password).test_client()
    response = await digest_login(client, "/crypt", "cassim", "abracadabra")
    body = (await response.get_data()).decode()
    assert_that(
        body,
        equal_to("entered:cassim"),
        "custom nonce storage callbacks must drive a working " "round trip",
    )


async def test_raises_a_clear_error_for_an_unsupported_algorithm():
    try:
        HTTPDigestAuth(algorithm="SHA-512")
        raised = None
    except ValueError as error:
        raised = str(error)
    assert_that(
        raised,
        contains_string("not supported"),
        "an unknown digest algorithm must be rejected at construction",
    )

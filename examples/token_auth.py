"""Token (Bearer) authentication example.

Run with::

    uv run python examples/token_auth.py

Then::

    curl -H "Authorization: Bearer secret-token-1" http://127.0.0.1:5000/
"""

from quart import Quart

from quart_httpauth import HTTPTokenAuth

app = Quart(__name__)
auth = HTTPTokenAuth(scheme="Bearer")

tokens = {
    "secret-token-1": "john",
    "secret-token-2": "susan",
}


@auth.verify_token
async def verify_token(token):
    return tokens.get(token)


@app.route("/")
@auth.login_required
async def index():
    return f"Hello, {auth.current_user()}!"


if __name__ == "__main__":
    app.run()

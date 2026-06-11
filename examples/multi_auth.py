"""Multiple authentication schemes on one route.

Run with::

    uv run python examples/multi_auth.py

Then either::

    curl -u susan:hunter2 http://127.0.0.1:5000/
    curl -H "Authorization: Bearer secret-token-1" http://127.0.0.1:5000/
"""

from quart import Quart
from werkzeug.security import check_password_hash, generate_password_hash

from quart_httpauth import HTTPBasicAuth, HTTPTokenAuth, MultiAuth

app = Quart(__name__)

basic_auth = HTTPBasicAuth()
token_auth = HTTPTokenAuth(scheme="Bearer")
multi_auth = MultiAuth(basic_auth, token_auth)

users = {"susan": generate_password_hash("hunter2")}
tokens = {"secret-token-1": "john"}


@basic_auth.verify_password
async def verify_password(username, password):
    if username in users and check_password_hash(users[username], password):
        return username


@token_auth.verify_token
async def verify_token(token):
    return tokens.get(token)


@app.route("/")
@multi_auth.login_required
async def index():
    return f"Hello, {multi_auth.current_user()}!"


if __name__ == "__main__":
    app.run()

"""Basic authentication example.

Run with::

    uv run python examples/basic_auth.py

Then::

    curl -u susan:hunter2 http://127.0.0.1:5000/
"""

from quart import Quart
from werkzeug.security import check_password_hash, generate_password_hash

from quart_httpauth import HTTPBasicAuth

app = Quart(__name__)
auth = HTTPBasicAuth()

users = {
    "susan": generate_password_hash("hunter2"),
    "john": generate_password_hash("bestpassword"),
}

roles = {
    "susan": "admin",
    "john": "user",
}


@auth.verify_password
async def verify_password(username, password):
    if username in users and check_password_hash(users[username], password):
        return username


@auth.get_user_roles
async def get_user_roles(user):
    return roles.get(user)


@app.route("/")
@auth.login_required
async def index():
    return f"Hello, {auth.current_user()}!"


@app.route("/admin")
@auth.login_required(role="admin")
async def admin():
    return f"Hello, admin {auth.current_user()}!"


if __name__ == "__main__":
    app.run()

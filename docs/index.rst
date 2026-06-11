quart-httpauth
==============

``quart-httpauth`` provides Basic, Digest and Token (Bearer) HTTP
authentication for `Quart <https://github.com/pallets/quart>`_ routes. It is an
async-native port of `Flask-HTTPAuth
<https://github.com/miguelgrinberg/flask-httpauth>`_ and preserves its public
API: class names, constructor arguments, decorator names, and callback
contracts are the same. The one intentional difference is that the request
pipeline and every callback are awaited, so your verify, role, and error
callbacks may be written as either ``def`` or ``async def``.

Installation
------------

.. code-block:: text

    uv pip install quart-httpauth

The distribution name is ``quart-httpauth``; the import name is
``quart_httpauth``.

Basic authentication
--------------------

.. code-block:: python

    from quart import Quart
    from quart_httpauth import HTTPBasicAuth
    from werkzeug.security import check_password_hash, generate_password_hash

    app = Quart(__name__)
    auth = HTTPBasicAuth()

    users = {"susan": generate_password_hash("hunter2")}

    @auth.verify_password
    async def verify_password(username, password):
        if username in users and check_password_hash(
                users[username], password):
            return username

    @app.route("/")
    @auth.login_required
    async def index():
        return f"Hello, {auth.current_user()}!"

Token authentication
--------------------

.. code-block:: python

    from quart_httpauth import HTTPTokenAuth

    auth = HTTPTokenAuth(scheme="Bearer")

    @auth.verify_token
    async def verify_token(token):
        return lookup_user(token)

Use ``HTTPTokenAuth(header="X-API-Key")`` to read the token from a custom
header, where the entire header value is the token and no scheme prefix is
expected.

Digest authentication
---------------------

.. code-block:: python

    from quart_httpauth import HTTPDigestAuth

    auth = HTTPDigestAuth()

    @auth.get_password
    async def get_password(username):
        return password_for(username)

By default the ``nonce`` and ``opaque`` values are stored in the Quart session.
For production, use a server-side session backend so these values cannot leak
through cookies.

Multiple schemes
----------------

.. code-block:: python

    from quart_httpauth import HTTPBasicAuth, HTTPTokenAuth, MultiAuth

    basic = HTTPBasicAuth()
    token = HTTPTokenAuth()
    multi = MultiAuth(basic, token)   # HTTPMultiAuth is an alias

    @app.route("/")
    @multi.login_required
    async def index():
        return f"Hello, {multi.current_user()}!"

Roles and optional authentication
----------------------------------

.. code-block:: python

    @auth.get_user_roles
    async def get_user_roles(user):
        return user.roles

    @app.route("/admin")
    @auth.login_required(role="admin")
    async def admin():
        return "for admins only"

    @app.route("/maybe")
    @auth.login_required(optional=True)
    async def maybe():
        user = auth.current_user()
        return f"Hello, {user or 'anonymous'}!"

Differences from Flask-HTTPAuth
-------------------------------

- The deprecated ``hash_password`` callback, the ``username()`` accessor, and
  the legacy ``get_password``-as-Basic-credential path are not ported. Use
  ``verify_password`` for Basic authentication. ``get_password`` is retained for
  ``HTTPDigestAuth``.
- The per-request user is stored on ``g.quart_httpauth_user``.

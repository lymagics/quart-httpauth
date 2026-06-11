"""Non-test helpers: fakes and a digest client.

This module is intentionally *not* a test module. The digest algorithm lives
here so that test bodies remain logic-free (no client-side digest recomputation
in the tests themselves), and the in-memory stores stand in for real
dependencies as fakes rather than mocks.
"""

import asyncio
import base64
import re
import socket
from hashlib import md5

import requests
from hypercorn.asyncio import serve
from hypercorn.config import Config


def basic_header(username, password, scheme="Basic", encoding="utf-8"):
    raw = username.encode(encoding) + b":" + password.encode(encoding)
    return scheme + " " + base64.b64encode(raw).decode("ascii")


def basic_header_from_bytes(raw, scheme="Basic"):
    return scheme + " " + base64.b64encode(raw).decode("ascii")


class CapturingLogger:
    """A fake logger that captures messages instead of printing them."""

    def __init__(self):
        self.messages = []

    def info(self, message, *args):
        self.messages.append(message % args if args else message)


def _h(text):
    return md5(text.encode("utf-8")).hexdigest()


def _parse_challenge(header_value):
    return dict(re.findall(r'(\w+)="([^"]+)"', header_value))


async def digest_login(
    client,
    path,
    username,
    password,
    *,
    method="GET",
    algorithm="MD5",
    nc="00000001",
    cnonce="0a4f113b",
    tamper_response=None,
    tamper_nonce=None,
    tamper_opaque=None,
):
    """Run a full digest challenge->response and return the final response.

    The whole algorithm lives in this fake client so callers (tests) make a
    single call and assert on the observable result.
    """
    challenge = await client.open(path, method=method)
    www = challenge.headers["WWW-Authenticate"]
    cookie = challenge.headers.get("Set-Cookie", "")
    fields = _parse_challenge(www)
    realm = fields["realm"]
    nonce = tamper_nonce or fields["nonce"]
    opaque = tamper_opaque or fields["opaque"]

    ha1 = _h(username + ":" + realm + ":" + password)
    if algorithm.lower() == "md5-sess":
        ha1 = _h(ha1 + ":" + nonce + ":" + cnonce)
    ha2 = _h(method + ":" + path)
    response = _h(":".join([ha1, nonce, nc, cnonce, "auth", ha2]))
    if tamper_response is not None:
        response = tamper_response

    authorization = (
        f'Digest username="{username}", realm="{realm}", '
        f'nonce="{nonce}", uri="{path}", response="{response}", '
        f'opaque="{opaque}", algorithm={algorithm}, qop=auth, '
        f'nc={nc}, cnonce="{cnonce}"'
    )

    headers = {"Authorization": authorization}
    if cookie:
        headers["Cookie"] = cookie.split(";")[0]
    return await client.open(path, method=method, headers=headers)


def _free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


async def live_get(app, path, headers):
    """Serve ``app`` over a real Hypercorn ASGI server and issue one GET.

    Returns the ``requests.Response`` so the caller asserts on the bytes that
    actually crossed a socket, exercising end-to-end header handling.
    """
    port = _free_port()
    config = Config()
    config.bind = [f"127.0.0.1:{port}"]
    shutdown = asyncio.Event()
    server = asyncio.ensure_future(serve(app, config, shutdown_trigger=shutdown.wait))
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                await asyncio.sleep(0.05)
        loop = asyncio.get_event_loop()
        url = f"http://127.0.0.1:{port}{path}"
        return await loop.run_in_executor(
            None, lambda: requests.get(url, headers=headers, timeout=5)
        )
    finally:
        shutdown.set()
        await server

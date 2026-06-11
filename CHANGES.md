# Changelog

## 0.0.1

Initial release. An async-native port of Flask-HTTPAuth to Quart.

- `HTTPBasicAuth` — HTTP Basic authentication (RFC 7617).
- `HTTPDigestAuth` — HTTP Digest authentication (RFC 7616, MD5 / MD5-Sess, `qop=auth`).
- `HTTPTokenAuth` — Bearer / custom-header token authentication.
- `MultiAuth` / `HTTPMultiAuth` — try multiple auth schemes in order on one route.
- Role-based authorization (`login_required(role=...)`) and optional
  authentication (`login_required(optional=True)`).
- Every user callback may be written as either `def` or `async def`; sync
  callbacks are offloaded to Quart's executor.

### Differences from Flask-HTTPAuth

- The deprecated `hash_password` callback, the `username()` accessor, and the
  legacy `get_password`-as-Basic-credential path are not ported. Use
  `verify_password` for Basic authentication. (`get_password` is retained for
  `HTTPDigestAuth`, where it is the primary mechanism.)
- The per-request user is stored on `g.quart_httpauth_user`.

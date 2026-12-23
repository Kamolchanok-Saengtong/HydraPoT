"""
api/auth.py — one shared secret, checked on every /api/v1 request.

DELIBERATELY THE SMALLEST THING THAT WORKS. v1 is a read-only intelligence
surface with exactly one kind of consumer: a SIEM, a script or an AI agent that
the operator wired up themselves. There are no user accounts to model, so there
is nothing for OAuth, JWT refresh, roles or permissions to describe. A header
compared against one key is the honest size of that problem, and a bigger
mechanism would only be more surface to get wrong.

OFF UNTIL A KEY EXISTS. With HYDRAPOT_API_KEY unset the API stays open -- which
is what a localhost dashboard wants, and what every deployment that predates
this file already assumes. Set the key and every v1 route requires it from that
moment on. There is no half-enabled state.

That is safe to default to because exposure is gated elsewhere: hp.py refuses
to bind 0.0.0.0 without --i-accept-public-exposure. Binding publicly is the
deliberate act; this is what you turn on when you do it.

    HYDRAPOT_API_KEY=...            in .env (gitignored) or the real environment
    curl -H 'X-API-Key: ...' ...

The key is read per request, not captured at import, so rotating it in the
environment takes effect without a restart.
"""
import os
import secrets

from fastapi import Header, HTTPException, Request

ENV_VAR = "HYDRAPOT_API_KEY"
HEADER = "X-API-Key"


def configured_key() -> str:
    """The key this deployment expects, or "" when auth is off."""
    return (os.environ.get(ENV_VAR) or "").strip()


# The operator's own browser (the Next.js dashboard at /app) calls v1 too. It
# never holds the key -- a key in page JavaScript is a key anyone can read --
# so a signed-in operator session counts instead. A state-changing request on
# that session must also carry the session's CSRF token in this header: the
# cookie is sent automatically, the header is not.
CSRF_HEADER = "X-HP-CSRF"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _operator_session_ok(request: Request) -> bool:
    """True for a request from a signed-in operator. Raises 403 on a write without CSRF."""
    from hydrasentinel import auth as dash_auth
    cookie = request.cookies.get(dash_auth.COOKIE, "")
    if not cookie or not dash_auth.read_session(cookie):
        return False
    if request.method not in _SAFE_METHODS and not dash_auth.csrf_ok(
            cookie, request.headers.get(CSRF_HEADER, "")):
        raise HTTPException(status_code=403, detail=f"missing or invalid {CSRF_HEADER} header")
    return True


def require_api_key(request: Request, x_api_key: str = Header(
        None, alias=HEADER,
        description=f"Shared secret. Required only when {ENV_VAR} is set on "
                    f"the server; the API is open otherwise.")):
    """FastAPI dependency. Attached to the whole v1 router, never per route --
    an endpoint added later is protected by existing, not by remembering.

    Passes with the key, or with a signed-in operator session (see above)."""
    expected = configured_key()
    if not expected:
        return                          # no key configured: auth is off
    if not x_api_key and _operator_session_ok(request):
        return
    # compare_digest, not ==, so a wrong key costs the same time whatever it
    # shares with the real one. Bytes because it rejects non-ASCII str input,
    # and a header can carry anything.
    presented = (x_api_key or "").encode("utf-8", "replace")
    if not secrets.compare_digest(presented, expected.encode("utf-8")):
        raise HTTPException(status_code=401,
                            detail=f"missing or invalid {HEADER} header",
                            headers={"WWW-Authenticate": HEADER})

"""Operator accounts: who can sign in to the dashboard, and invite links.

Session-only. An API key is a machine credential and has no operator behind
it, so these answer 403 to it: managing people needs a person. Changes need
an admin (hydrasentinel/auth.py decides that), and nothing here ever returns
a password hash or an invite token after the moment it is created.
"""
import time

from fastapi import APIRouter, Body, HTTPException, Request

router = APIRouter()

ONLINE_S = 900      # seen within 15 minutes counts as "active now"


def _me(request: Request) -> str:
    from hydrasentinel import auth
    me = auth.read_session(request.cookies.get(auth.COOKIE, "")).get("username", "")
    if not me:
        raise HTTPException(403, "managing accounts needs a signed-in operator, not an API key")
    return me


def _admin(request: Request) -> str:
    from hydrasentinel import auth
    me = _me(request)
    if not auth.is_admin(me):
        raise HTTPException(403, "only an admin can change accounts")
    return me


@router.get("/accounts", summary="Operator accounts and open invites", tags=["accounts"])
def list_accounts(request: Request):
    from hydrasentinel import auth
    me = _me(request)
    admin = auth.is_admin(me)
    now = time.time()
    conn = auth._connect()
    try:
        users = conn.execute("SELECT username, created, role FROM users ORDER BY created").fetchall()
        seen = dict(conn.execute("SELECT username, MAX(last_seen) FROM operator_sessions GROUP BY username").fetchall())
        invites = conn.execute(
            "SELECT username, expires, uses_left, created, link_token, label FROM invites "
            "WHERE uses_left > 0 AND expires > ? ORDER BY expires", (now,)).fetchall()
    finally:
        conn.close()
    base = auth.invite_base()
    out_invites = []
    for name, expires, uses, created, sealed, label in invites:
        # Only an admin may see a link: it is the credential that makes an account.
        token = auth.open_link(sealed)
        out_invites.append({"id": created, "for": None if name in ("", auth.OPEN_INVITE) else name,
                            "label": label, "uses_left": uses, "expires": expires,
                            "link": base + token if token else None})
    # Who else has an account, and when they were last on, is the admin's to see.
    # An invited operator sees only their own account.
    if not admin:
        users = [u for u in users if u[0] == me]
        out_invites = []
    return {
        "me": me, "admin": admin, "now": now,
        "users": [{"username": u, "role": role, "created": created, "you": u == me,
                   "last_seen": seen.get(u), "online": bool(seen.get(u)) and now - seen[u] < ONLINE_S}
                  for u, created, role in users],
        "invites": out_invites,
    }


@router.post("/accounts/invite", summary="Make an invite link (admin)", tags=["accounts"])
def new_invite(request: Request, body: dict = Body(default={}, examples=[{"username": None, "hours": 24, "uses": 1}])):
    from hydrasentinel import auth
    _admin(request)
    name = (body.get("username") or "").strip() or None
    try:
        token = auth.create_invite(name, hours=float(body.get("hours") or 24), uses=body.get("uses") or 1)
    except (ValueError, FileExistsError) as e:     # bad name, or that operator exists
        raise HTTPException(422, str(e))
    return {"link": auth.invite_base() + token, "for": name}


@router.post("/accounts/invite/revoke", summary="Withdraw an open invite (admin)", tags=["accounts"])
def revoke_invite(request: Request, body: dict = Body(..., examples=[{"id": 1766300000.5}])):
    from hydrasentinel import auth
    ok, msg = auth.revoke_invite(_admin(request), float(body.get("id") or 0))
    if not ok:
        raise HTTPException(404, msg)
    return {"ok": True, "message": msg}


@router.post("/accounts/invite/label", summary="Name an invite (admin)", tags=["accounts"])
def label_invite(request: Request, body: dict = Body(..., examples=[{"id": 1766300000.5, "label": "Night shift"}])):
    from hydrasentinel import auth
    ok, msg = auth.set_invite_label(_admin(request), float(body.get("id") or 0), str(body.get("label") or ""))
    if not ok:
        raise HTTPException(404, "that invite is gone")
    return {"ok": True, "message": msg}


@router.post("/accounts/delete", summary="Delete another operator's account (admin)", tags=["accounts"])
def delete_account(request: Request, body: dict = Body(..., examples=[{"username": "old-operator"}])):
    from hydrasentinel import auth
    ok, msg = auth.delete_account(_admin(request), str(body.get("username") or ""))
    if not ok:
        raise HTTPException(422, msg)
    return {"ok": True, "message": msg}

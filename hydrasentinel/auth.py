"""
hydrasentinel/auth.py — operator login for the dashboard.

WHY THIS EXISTS AT ALL. The dashboard shows every credential the honeypot ever
collected and ships a read-only SQL console over the capture database. Until
this file, `hp --dashboard` refused any non-loopback bind for exactly that
reason -- the only protection was "nothing is listening". That works for one
analyst on one laptop and stops being an answer the moment the console is
something a team opens.

NOT MODELLED ON api/auth.py, deliberately. That file is one shared secret,
off until a key exists, because its consumer is a SIEM or a script that can be
handed a header. This one's consumer is a browser, so it needs a form, a
session and a logout -- and it has no off switch, because "open" is not a state
a SQL console over harvested credentials should be able to reach.

NO WEB-BASED FIRST-RUN SETUP. Serving a "create the admin account" page would
hand the account to whoever reached the port first; on an internet-facing
sensor that is the wrong race to run. The account is created from the CLI
(`hp --dashboard-passwd`), because anyone who can run `hp` already owns the
box -- the CLI is an authenticated channel for free. Until an account exists
the dashboard serves one page saying so.

    hp --dashboard-passwd       create or rotate the operator account

STATE LIVES IN SQLITE, IN ITS OWN FILE. Two of the four things this module owes
-- invalidating a session on logout, and throttling login attempts across
uvicorn workers -- are impossible for a stateless signed cookie, because
workers are separate processes with separate memory. One small database solves
both.

That database is NOT core/storage.py's capture DB. The dashboard's Database
page runs `connect_readonly()` against that one, so operator sessions stored
there would be selectable from the very UI they gate. Sessions are also stored
as a SHA-256 of the token, never the token, so a leaked file yields nothing a
browser could present.
"""
import base64
import contextlib
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time

from itsdangerous import BadSignature, URLSafeSerializer

from core.config_loader import load_config

# Repo root, not hydrasentinel/ -- a cwd-relative path would put the credential file
# wherever the dashboard happened to be started from, and a fresh empty one
# reads as "no account configured", i.e. a locked-out operator.
_HERE = os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".."))
_CONFIG_PATH = os.path.join(_HERE, "config.yaml")

COOKIE = "hp_session"
CSRF_FIELD = "csrf_token"
LOGIN_PATH = "/_hp/login"
LOGOUT_PATH = "/_hp/logout"

# Env override for the store path. Containers mount it where they choose and
# the tests need a temp dir; both beat editing config.yaml. Accounts and
# sessions now share this one file, so there is one path to override, not two.
ENV_SESSION_DB = "HYDRAPOT_DASHBOARD_SESSION_DB"


def cfg():
    """The dashboard.auth section. Read per call, not captured at import, so
    rotating the credential path or a timeout takes effect on the next request
    rather than at the next restart.

    Parsed again only when the file changes: the YAML parse costs ~58 ms and one
    request calls this several times, which made every page and asset slow."""
    try:
        stamp = (_CONFIG_PATH, os.stat(_CONFIG_PATH).st_mtime_ns)
    except OSError:
        return load_config(_CONFIG_PATH).dashboard.auth
    hit = _CFG_CACHE.get("v")
    if hit and hit[0] == stamp:
        return hit[1]
    value = load_config(_CONFIG_PATH).dashboard.auth
    _CFG_CACHE["v"] = (stamp, value)
    return value


_CFG_CACHE = {}


def _abs(path: str) -> str:
    return path if os.path.isabs(path) else os.path.join(_HERE, path)


def session_db_path() -> str:
    return _abs(os.environ.get(ENV_SESSION_DB) or cfg().session_db)


# ─── Saved invite links ──────────────────────────────────────────────────────
# A link is kept so an admin can copy it again, sealed with a key that lives
# beside the database, not in it: a copy of the database alone opens nothing.

def _invite_key():
    from cryptography.fernet import Fernet
    path = os.path.join(os.path.dirname(session_db_path()), "invite.key")
    try:
        with open(path, "rb") as f:
            return Fernet(f.read().strip())
    except FileNotFoundError:
        key = Fernet.generate_key()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return Fernet(key)


def _seal(token: str) -> str:
    return _invite_key().encrypt(token.encode()).decode()


def open_link(sealed):
    """The invite token a saved link holds, or None if it cannot be read."""
    if not sealed:
        return None
    from cryptography.fernet import InvalidToken
    try:
        return _invite_key().decrypt(sealed.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# ─── Password hashing ────────────────────────────────────────────────────────
# scrypt from hashlib: memory-hard, in the standard library since 3.6, and no
# new dependency to vet. bcrypt/argon2 would both be defensible and both would
# be a package.

_HASH_FORMAT = "scrypt${n}${r}${p}${salt}${hash}"


def hash_password(password: str, *, n=None, r=None, p=None,
                  salt: bytes = None) -> str:
    """A self-describing hash string: the parameters travel with it.

    Storing n/r/p in the hash rather than reading them from config at verify
    time is what lets the cost be raised later without locking out the account
    that was hashed under the old cost.
    """
    c = cfg()
    n = int(n or c.scrypt_n)
    r = int(r or c.scrypt_r)
    p = int(p or c.scrypt_p)
    salt = salt or secrets.token_bytes(16)
    # maxmem must be stated explicitly: OpenSSL's default is 32MB and n=16384,
    # r=8 needs ~16MB, so a raised cost would otherwise fail at the library
    # rather than at a parameter check.
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                            maxmem=256 * 1024 * 1024, dklen=32)
    return _HASH_FORMAT.format(
        n=n, r=r, p=p,
        salt=base64.b64encode(salt).decode(),
        hash=base64.b64encode(digest).decode())


def verify_password(password: str, stored: str) -> bool:
    """Constant-time compare against a hash produced above."""
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        digest = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                                n=int(n), r=int(r), p=int(p),
                                maxmem=256 * 1024 * 1024,
                                dklen=len(expected))
    except Exception:
        # A malformed or truncated credential file must read as "wrong
        # password", never as "no password required".
        return False
    return hmac.compare_digest(digest, expected)


# ─── Accounts (the `users` table) ────────────────────────────────────────────
# Every registered dashboard account is a row in users(username, password_hash,
# created, role). Accounts live in the same SQLite file as the sessions they
# authorise -- one store to back up, one path to point at -- but in their own
# table, never mixed with the honeypot's capture DB.

def get_user(username: str) -> dict:
    """One account row as a dict (incl. password_hash), or {} if no such user."""
    if not username:
        return {}
    with _store() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username=?", (username,)).fetchone()
    return dict(row) if row else {}


def list_users() -> list:
    """Every registered username, oldest first."""
    with _store() as conn:
        return [r[0] for r in
                conn.execute("SELECT username FROM users ORDER BY created")]


def user_exists(username: str) -> bool:
    return bool(get_user(username))


def configured() -> bool:
    """True once at least one operator account exists. The gate is
    unconditional; this only distinguishes "sign in" from "no account yet"."""
    with _store() as conn:
        return conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


_DUMMY_HASH = None


def authenticate(username: str, password: str):
    """Return the username on a correct user+password, else None.

    An unknown username still pays for one scrypt verify (against a throwaway
    hash) so response time cannot be used to tell a real username from a
    fabricated one -- the same no-oracle property the single-account code had.
    """
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    user = get_user(username or "")
    ok = verify_password(password or "", user.get("password_hash") or _DUMMY_HASH)
    return user["username"] if (user and ok) else None


def write_credential(username: str, password: str, *, rotate: bool = False) -> str:
    """Register an operator account, or rotate an existing one's password.
    Returns the database path the account was written to (the CLI echoes it).

    rotate=False creates a new account and refuses if the username is already
    taken (FileExistsError), so a typo never silently overwrites another
    operator. rotate=True is the deliberate password change for a known name.

    The cookie-signing secret is created once, with the first account, and
    shared by every account and every uvicorn worker -- a per-account key would
    mean a cookie minted for one operator was rejected the instant another
    signed in, and a per-process key would log everyone out on reload.
    """
    _ensure_secret()
    ph = hash_password(password)
    now = time.time()
    with _store() as conn:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        if exists and not rotate:
            raise FileExistsError(
                f"operator '{username}' already exists; "
                f"pass rotate=True to change the password")
        if exists:
            conn.execute("UPDATE users SET password_hash=? WHERE username=?",
                         (ph, username))
            # A password change must not leave that user's old sessions usable.
            conn.execute("DELETE FROM operator_sessions WHERE username=?",
                         (username,))
        else:
            # The first account is the admin; everyone after joins as an operator.
            first = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None
            conn.execute(
                "INSERT INTO users (username, password_hash, created, role) "
                "VALUES (?,?,?,?)", (username, ph, now, ADMIN if first else "operator"))
    return session_db_path()


ADMIN = "admin"


def first_admin(username: str = "admin"):
    """Create the first account with a random password, or None if one exists.

    Only for the Docker container, whose log is read with host access, the same
    trust as the CLI: still no web page that hands the account to whoever
    reaches the port first.
    """
    if configured():
        return None
    import secrets
    password = secrets.token_urlsafe(18)      # 24 characters
    write_credential(username, password)
    return password


def role_of(username: str) -> str:
    return get_user(username).get("role") or "operator"


def is_admin(username: str) -> bool:
    return bool(username) and role_of(username) == ADMIN


def set_role(username: str, role: str) -> bool:
    """Change an account's role. False if there is no such account."""
    if role not in (ADMIN, "operator"):
        raise ValueError("role must be 'admin' or 'operator'")
    with _store() as conn:
        return conn.execute("UPDATE users SET role=? WHERE username=?",
                            (role, username)).rowcount > 0


def delete_account(actor: str, target: str):
    """An admin removes another account. Returns (ok, message).

    Refused for a non-admin and for the admin's own account, so the dashboard
    can never be left without anyone able to manage it. The target's open
    sessions and any invite still waiting under their name go with them."""
    if not is_admin(actor):
        return False, "Only an admin can delete accounts"
    if target == actor:
        return False, "You cannot delete your own account"
    if not user_exists(target):
        return False, f"No account named {target}"
    delete_user(target)
    with _store() as conn:
        conn.execute("DELETE FROM invites WHERE username=?", (target,))
    return True, f"Deleted {target}"


def revoke_invite(actor: str, created: float):
    """An admin withdraws one open invite (found by its creation time). Returns (ok, message)."""
    if not is_admin(actor):
        return False, "Only an admin can revoke invites"
    with _store() as conn:
        cur = conn.execute("DELETE FROM invites WHERE created=?", (float(created),))
    return (cur.rowcount > 0), ("Invite revoked" if cur.rowcount else "That invite is already gone")


def set_invite_label(actor: str, created: float, label: str):
    """An admin names an invite so they can tell links apart. Returns (ok, message)."""
    if not is_admin(actor):
        return False, "Only an admin can label invites"
    with _store() as conn:
        cur = conn.execute("UPDATE invites SET label=? WHERE created=?",
                           ((label or "").strip()[:60] or None, float(created)))
    return cur.rowcount > 0, "Label saved"


def delete_user(username: str) -> bool:
    """Remove an account and every session it holds. True if a row went."""
    with _store() as conn:
        conn.execute("DELETE FROM operator_sessions WHERE username=?",
                     (username,))
        cur = conn.execute("DELETE FROM users WHERE username=?", (username,))
        return cur.rowcount > 0


def _meta_get(key: str):
    with _store() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else None


def _ensure_secret():
    """Create the shared cookie-signing secret once, if it is not there yet."""
    with _store() as conn:
        row = conn.execute(
            "SELECT 1 FROM meta WHERE key='session_secret'").fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('session_secret', ?)",
                (secrets.token_urlsafe(32),))


def _signing_secret() -> bytes:
    secret = _meta_get("session_secret")
    if not secret:
        raise RuntimeError("no operator account: nothing to sign sessions with")
    return secret.encode("utf-8")


# ─── Invites ─────────────────────────────────────────────────────────────────
# A one-time link the operator creates from the CLI and hands to a colleague,
# who then sets their own password. It exists so the operator never has to
# choose or send anyone's password, and it keeps the rule that only someone
# with shell access can create an account: the link is made by `hp`, the web
# page can only REDEEM one. Only a SHA-256 of the token is stored, so a copy of
# the database cannot be used to redeem anything.

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
INVITE_PATH = "/_hp/invite/"


def invite_host() -> str:
    """The name to put in an invite link: the first `tls_names` entry if the
    operator set one, else this machine's LAN address (never "localhost")."""
    dash = load_config(_CONFIG_PATH).dashboard
    names = list(getattr(dash, "tls_names", None) or [])
    if names:
        return str(names[0])
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect(("192.0.2.1", 9))      # no packet is sent; picks the LAN interface
            return sk.getsockname()[0]
    except OSError:
        return socket.gethostname()


def invite_base() -> str:
    return f"https://{invite_host()}:{load_config(_CONFIG_PATH).dashboard.https_port}{INVITE_PATH}"

OPEN_INVITE = "anyone"        # `hp --dashboard-invite anyone`: the visitor picks their name
RESERVED = {OPEN_INVITE}
MAX_OPEN_USES = 100


def _check_name(username: str):
    if not USERNAME_RE.match(username or "") or username in RESERVED:
        raise ValueError("username must be 3-32 characters: letters, digits, . _ -")
    if user_exists(username):
        raise FileExistsError(f"operator '{username}' already exists")


def create_invite(username, hours: float = 24.0, uses: int = None) -> str:
    """Make an invite and return its token (shown once).

    A name makes a link for that person, good once. `username=None` makes an
    OPEN link: whoever opens it picks their own name, up to `uses` times
    (default 10, at most 100). An open link lets anyone who receives it create
    an operator account, so it is capped in both uses and time.

    A new invite for the same name replaces the old one. Open links do not
    replace each other: each is usually for a different person, and a new one
    must not break the link already sent to someone else.
    """
    open_link = username is None
    if open_link:
        uses = max(1, min(int(uses or 10), MAX_OPEN_USES))
    else:
        _check_name(username)
        uses = 1
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _store() as conn:
        if open_link:
            conn.execute("DELETE FROM invites WHERE expires<? OR uses_left<=0", (now,))
        else:
            conn.execute("DELETE FROM invites WHERE username=? OR expires<? OR uses_left<=0",
                         (username, now))
        conn.execute("INSERT INTO invites (token_hash, username, created, expires, "
                     "uses_left, link_token) VALUES (?,?,?,?,?,?)",
                     (_token_hash(token), "" if open_link else username, now,
                      now + float(hours) * 3600, uses, _seal(token)))
    return token


def get_invite(token: str) -> dict:
    """The invite row if the token is real, has uses left and is unexpired, else
    {}. Unknown, used up and expired are indistinguishable to the caller."""
    if not token:
        return {}
    with _store() as conn:
        row = conn.execute(
            "SELECT * FROM invites WHERE token_hash=? AND uses_left>0 "
            "AND expires>?", (_token_hash(token), time.time())).fetchone()
    return dict(row) if row else {}


def redeem_invite(token: str, password: str, username: str = None) -> str:
    """Spend one use of the invite and create the account. Returns the username.

    For a named invite the name comes from the invite and `username` is ignored;
    for an open one the visitor supplies it. The use is claimed with one
    conditional UPDATE, so a single-use link cannot be won by two people.
    Raises LookupError for a bad link, ValueError for a bad name or short
    password, FileExistsError for a name already taken -- the last two before
    anything is spent, so the visitor can correct and retry.
    """
    minimum = int(cfg().min_password_length)
    if len(password or "") < minimum:
        raise ValueError(f"password must be at least {minimum} characters")
    row = get_invite(token)
    if not row:
        raise LookupError("invite is not valid")
    name = row["username"] or (username or "").strip()
    _check_name(name)
    th = _token_hash(token)
    now = time.time()
    with _store() as conn:
        cur = conn.execute(
            "UPDATE invites SET uses_left=uses_left-1, used_at=? WHERE token_hash=? "
            "AND uses_left>0 AND expires>?", (now, th, now))
        if cur.rowcount != 1:
            raise LookupError("invite is not valid")
    try:
        write_credential(name, password)
    except FileExistsError:
        with _store() as conn:                    # someone took the name a moment ago
            conn.execute("UPDATE invites SET uses_left=uses_left+1 WHERE token_hash=?",
                         (th,))
        raise
    return name


# ─── Session + throttle store ────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created       REAL NOT NULL,
    role          TEXT NOT NULL DEFAULT 'operator'
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operator_sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created    REAL NOT NULL,
    last_seen  REAL NOT NULL,
    src_ip     TEXT
);
CREATE TABLE IF NOT EXISTS invites (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    created    REAL NOT NULL,
    expires    REAL NOT NULL,
    used_at    REAL,
    uses_left  INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS login_attempts (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL,
    ts     REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts_ip ON login_attempts(src_ip, ts);
"""


def _connect() -> sqlite3.Connection:
    """A WAL-mode connection, fresh per call -- sqlite3 connections are not
    thread-safe and uvicorn dispatches the mounted WSGI app across a pool.

    WAL is what makes the cross-worker story work: several processes reading
    and writing this file concurrently is the normal case, not the exception.
    """
    path = session_db_path()
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    # 0600 from creation. sqlite3.connect() would make it 0644, and this file
    # holds session material.
    if not os.path.exists(path):
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            pass
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(_SCHEMA)
    # An `invites` table made before open links existed has no uses_left. Add it,
    # and keep links that were already spent spent.
    cols = {r[1] for r in conn.execute("PRAGMA table_info(invites)")}
    # The link itself and a label are kept so an admin can copy a link again.
    for col in ("link_token", "label"):
        if col not in cols:
            conn.execute(f"ALTER TABLE invites ADD COLUMN {col} TEXT")
    # Links saved before they were sealed
    for tok_hash, raw in conn.execute(
            "SELECT token_hash, link_token FROM invites WHERE link_token IS NOT NULL "
            "AND link_token NOT LIKE 'gAAAAA%'").fetchall():
        conn.execute("UPDATE invites SET link_token=? WHERE token_hash=?",
                     (_seal(raw), tok_hash))
    conn.commit()
    if "uses_left" not in cols:
        conn.execute("ALTER TABLE invites ADD COLUMN uses_left INTEGER NOT NULL DEFAULT 1")
        conn.execute("UPDATE invites SET uses_left=0 WHERE used_at IS NOT NULL")
        conn.commit()
    # Accounts made before roles mattered are all 'operator': the oldest is the admin.
    if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone() is None:
        conn.execute("UPDATE users SET role='admin' WHERE username="
                     "(SELECT username FROM users ORDER BY created LIMIT 1)")
        conn.commit()
    return conn


@contextlib.contextmanager
def _store():
    """A committed, CLOSED connection.

    `with sqlite3.connect(...)` commits but does not close, so using the
    connection itself as the context manager leaks a file descriptor per
    request -- which a dashboard polling on an interval reaches surprisingly
    quickly.
    """
    conn = _connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _reset_store():
    """Drop every session and every recorded attempt."""
    with _store() as conn:
        conn.execute("DELETE FROM operator_sessions")
        conn.execute("DELETE FROM login_attempts")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def open_session(username: str, src_ip: str = "") -> str:
    """Record a new session and return the signed cookie value."""
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _store() as conn:
        conn.execute(
            "INSERT INTO operator_sessions (token_hash, username, created, "
            "last_seen, "
            "src_ip) VALUES (?,?,?,?,?)",
            (_token_hash(token), username, now, now, src_ip))
    # Signed as well as stored. The signature is what stops a flood of
    # guessed cookies from reaching SQLite at all -- a forgery is rejected on
    # arithmetic, before any I/O.
    return URLSafeSerializer(_signing_secret(), salt="hp-session").dumps(token)


def read_session(cookie_value: str) -> dict:
    """Validate a cookie. Returns the session row as a dict, or {}.

    Checks, in order: the account exists, the signature holds, the session is
    on record (so logout really revokes), and neither the absolute lifetime
    nor the idle timeout has passed. Any failure is indistinguishable to the
    caller -- there is no "expired" vs "forged" distinction to leak.
    """
    if not cookie_value or not configured():
        return {}
    try:
        token = URLSafeSerializer(_signing_secret(),
                                  salt="hp-session").loads(cookie_value)
    except (BadSignature, RuntimeError):
        return {}

    c = cfg()
    now = time.time()
    hard = float(c.session_lifetime_minutes) * 60
    idle = float(c.session_idle_minutes) * 60
    th = _token_hash(token)
    with _store() as conn:
        row = conn.execute(
            "SELECT * FROM operator_sessions WHERE token_hash=?",
            (th,)).fetchone()
        if row is None:
            return {}
        if now - row["created"] > hard or now - row["last_seen"] > idle:
            conn.execute("DELETE FROM operator_sessions WHERE token_hash=?", (th,))
            return {}
        conn.execute(
            "UPDATE operator_sessions SET last_seen=? WHERE token_hash=?",
                     (now, th))
        return dict(row)


def close_session(cookie_value: str) -> bool:
    """Revoke one session. True if a session was actually removed.

    This is the reason sessions are stored at all: a signed cookie alone
    cannot be withdrawn, so "log out" would mean "please stop using it".
    """
    if not cookie_value:
        return False
    try:
        token = URLSafeSerializer(_signing_secret(),
                                  salt="hp-session").loads(cookie_value)
    except (BadSignature, RuntimeError):
        return False
    with _store() as conn:
        cur = conn.execute("DELETE FROM operator_sessions WHERE token_hash=?",
                           (_token_hash(token),))
        return cur.rowcount > 0


def prune_sessions() -> int:
    """Delete sessions past either timeout. Returns how many went."""
    c = cfg()
    now = time.time()
    with _store() as conn:
        cur = conn.execute(
            "DELETE FROM operator_sessions "
            "WHERE ? - created > ? OR ? - last_seen > ?",
            (now, float(c.session_lifetime_minutes) * 60,
             now, float(c.session_idle_minutes) * 60))
        return cur.rowcount


# ─── CSRF ────────────────────────────────────────────────────────────────────
# Derived from the session token, not stored. An HMAC over the token means any
# request that can prove it holds the session can also produce the right token,
# while a cross-site attacker -- who can cause a request to be SENT with the
# cookie but cannot READ the cookie -- cannot.
#
# SameSite=Lax on the cookie already blocks the cross-site POST in a current
# browser. This is the second lock, for the browser that doesn't honour it and
# for the same-site-but-untrusted case.

def csrf_token(cookie_value: str) -> str:
    """The CSRF token that pairs with this cookie. "" when there is none."""
    if not cookie_value:
        return ""
    try:
        return hmac.new(_signing_secret(), b"csrf:" + cookie_value.encode(),
                        hashlib.sha256).hexdigest()
    except RuntimeError:
        return ""


def csrf_ok(cookie_value: str, presented: str) -> bool:
    expected = csrf_token(cookie_value)
    if not expected or not presented:
        return False
    return hmac.compare_digest(expected, presented)


# The login form has no session yet, so it cannot use the token above. It gets
# a double-submit pair instead: one random value placed in BOTH a cookie and a
# hidden field, which must match on POST. An attacker can forge the field but
# cannot set a cookie on this origin, so they cannot make the two agree.
CSRF_COOKIE = "hp_csrf"


def new_form_token() -> str:
    return secrets.token_urlsafe(32)


def form_token_ok(cookie_value: str, presented: str) -> bool:
    if not cookie_value or not presented:
        return False
    return hmac.compare_digest(cookie_value, presented)


# ─── Login throttle ──────────────────────────────────────────────────────────
# In SQLite rather than a module-level dict, because uvicorn workers are
# separate processes: an in-memory counter divides the real limit by the worker
# count, so `--workers 4` with max_attempts=5 would allow 20.

def attempts_remaining(src_ip: str) -> int:
    """How many failures this IP may still make before the lockout."""
    c = cfg()
    cutoff = time.time() - float(c.lockout_minutes) * 60
    with _store() as conn:
        conn.execute("DELETE FROM login_attempts WHERE ts < ?", (cutoff,))
        used = conn.execute(
            "SELECT COUNT(*) n FROM login_attempts WHERE src_ip=? AND ts>=?",
            (src_ip or "", cutoff)).fetchone()["n"]
    return max(0, int(c.max_attempts) - int(used))


def locked_out(src_ip: str) -> bool:
    return attempts_remaining(src_ip) <= 0


def record_failure(src_ip: str):
    with _store() as conn:
        conn.execute("INSERT INTO login_attempts (src_ip, ts) VALUES (?,?)",
                     (src_ip or "", time.time()))


def clear_failures(src_ip: str):
    """Called on a successful login, so a typo earlier in the day does not
    count toward a lockout hours later."""
    with _store() as conn:
        conn.execute("DELETE FROM login_attempts WHERE src_ip=?",
                     (src_ip or "",))


# ─── Which paths skip the session gate ───────────────────────────────────────

def _open_patterns():
    """Compiled once per call from config -- the list is four entries and this
    is not the hot path, and reading it live means a deployment can open a
    path without a restart."""
    return [re.compile(p) for p in cfg().open_paths]


_INVITE_RE = re.compile(r"^" + re.escape(INVITE_PATH) + r"[A-Za-z0-9_-]+$")


def is_open_path(path: str) -> bool:
    """True for paths served without a session cookie.

    Regex, from config, rather than a hardcoded prefix list: `/assets/` has to
    stay open so the login page can load the logo, and a prefix test would
    silently open anything that happened to share a prefix with it.
    """
    # An invite link is open in code, not in config: it cannot work behind the
    # login it exists to get past, the token in it is the credential, and a
    # config.yaml written before invites existed must not silently break them.
    if _INVITE_RE.match(path or ""):
        return True
    return any(p.search(path or "") for p in _open_patterns())

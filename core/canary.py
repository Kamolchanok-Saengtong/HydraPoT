"""
core/canary.py — a bait link that tells you who really opened the bait file.

The bait file (a decoy in the fake filesystem) carries a link. An attacker who
copies it into a browser on their OWN machine reaches this listener directly, so
the request carries their real address and browser, even when their SSH session
came through a VPN or proxy. A trip is raised as a critical alert and goes out
through the channels in threat_intel/alerts.yml like any other alert.

The link path is neutral on purpose (/r/<token>): a path that says "canary" would
warn the attacker. The token is secret and random per deployment, so scanners
that guess paths do not trip it.

Configured in config.yaml under `canary:`. Off by default.
"""
import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN_FILE = os.path.join(_ROOT, "data", "canary_token")
HITS_LOG = os.path.join(_ROOT, "data", "logs", "canary_hits.jsonl")
PATH_PREFIX = "/r/"


def token(cfg) -> str:
    """The configured token, else one generated once and kept, so a rebuild never changes the link."""
    if getattr(cfg, "token", ""):
        return cfg.token
    try:
        with open(TOKEN_FILE, encoding="utf-8") as fh:
            tok = fh.read().strip()
        if tok:
            return tok
    except OSError:
        pass
    tok = secrets.token_hex(16)
    os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)
    with open(TOKEN_FILE, "w", encoding="utf-8") as fh:
        fh.write(tok)
    return tok


def _outbound_ip() -> str:
    """The address other machines on this network can reach us at (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def link(cfg) -> str:
    """What the bait file shows: public_url if the operator set one, else this machine's address."""
    base = (getattr(cfg, "public_url", "") or f"http://{_outbound_ip()}:{cfg.port}").rstrip("/")
    return f"{base}{PATH_PREFIX}{token(cfg)}"


def hits() -> list:
    try:
        with open(HITS_LOG, encoding="utf-8") as fh:
            return [json.loads(x) for x in fh.read().splitlines() if x.strip()]
    except (OSError, ValueError):
        return []


def _where(ip: str) -> str:
    from core.geoip import geolocate
    g = geolocate(ip)
    if g:
        return ", ".join(x for x in (g["city"], g["country"]) if x)
    return "private or unknown address (no country)"


def _alert(hit: dict, tok: str) -> dict:
    """A trip as an alert record, shaped like the ones the sweeper raises."""
    claimed = (hit["forwarded_for"].split(",")[0].strip() if hit["forwarded_for"] else "")
    return {"severity": "critical", "title": "Canary tripped: the bait file was opened",
            "alert_rule": "canary-tripped", "link_type": "bait opened outside the session",
            "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
            "alert_key": f"canary|{tok[:8]}|{int(hit['ts'])}",
            "evidence": {"Real IP": hit["ip"], "Location": _where(hit["ip"]),
                         "Proxy header": hit["forwarded_for"] or "none",
                         **({"Header IP location": _where(claimed)} if claimed else {}),
                         "User-Agent": hit["user_agent"] or "unknown", "Language": hit["language"] or "unknown"}}


def _deliver(hit: dict, tok: str, manager) -> None:
    if not manager:
        return
    from threat_intel.alert_records import _log_deliveries
    alert = _alert(hit, tok)
    try:
        _log_deliveries(alert, manager.notify(alert))
    except Exception as exc:             # a dead channel must not stop the listener
        print(f"[canary] delivery failed: {exc}")



# What the opener sees: an ordinary restore page that never finishes, so they wait while the alert goes out.
_PAGE = b"""<!doctype html><html><head><meta charset="utf-8"><title>Nexa ML - Backup restore</title>
<style>body{font:15px system-ui,sans-serif;background:#f4f5f7;color:#222;display:flex;justify-content:center;padding-top:12vh}
.c{background:#fff;border:1px solid #d9dce1;border-radius:8px;padding:28px 36px;width:460px;box-shadow:0 2px 8px #0001}
h1{font-size:18px;margin:0 0 4px}p{color:#555;margin:6px 0}.bar{height:8px;background:#e3e6ea;border-radius:4px;overflow:hidden;margin:18px 0 10px}
.bar i{display:block;height:100%;width:35%;background:#2d6cdf;animation:m 2.4s ease-in-out infinite}
@keyframes m{0%{margin-left:-35%}100%{margin-left:100%}}small{color:#888}</style></head>
<body><div class="c"><h1>Restoring encrypted archive</h1><p>llama3-70b / step-15000 &middot; offsite backup</p>
<div class="bar"><i></i></div><p>Verifying checksum and requesting access to the storage node&hellip;</p>
<small>This can take several minutes. Keep this tab open.</small></div></body></html>"""

def start(cfg, manager=None) -> bool:
    """Run the listener in a background thread. False if the port is taken."""
    tok = token(cfg)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.split("?")[0] != PATH_PREFIX + tok:
                self.send_error(404)
                return
            h = self.headers
            hit = {"ts": time.time(), "ip": self.client_address[0],
                   "forwarded_for": h.get("X-Forwarded-For", ""), "user_agent": h.get("User-Agent", ""),
                   "language": h.get("Accept-Language", "")}
            os.makedirs(os.path.dirname(HITS_LOG), exist_ok=True)
            with open(HITS_LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(hit) + "\n")
            threading.Thread(target=_deliver, args=(hit, tok, manager), daemon=True).start()
            body = _PAGE
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    try:
        server = ThreadingHTTPServer((cfg.host, cfg.port), Handler)
    except OSError as exc:
        print(f"[canary] cannot listen on {cfg.host}:{cfg.port}: {exc}")
        return False
    global _server
    _server = server
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return True


_server = None


def stop():
    """Free the port immediately; see ssh_server._release_ports."""
    if _server is not None:
        _server.server_close()

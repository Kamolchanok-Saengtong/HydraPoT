#!/usr/bin/env python3
"""Stand-in SOC for the demo. n8n POSTs incidents and firewall requests here;
the page polls /data and shows them live. MITRE names come from HydraPoT's catalog."""
import json, os, re
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CAT = json.load(open("/mnt/data-partition/honeypot/threat_intel/mitre_catalog.json"))
BOX = {"soc": [], "firewall": [], "canary": []}
FEED = {}      # indicator -> {"type","first_seen","why"}; served as /blocklist.txt
N8N_CANARY = "http://127.0.0.1:5678/webhook/canary"
# What the SOAR reports back goes to HydraPoT's production API; HydraSentinel's SOAR page reads it from there.
API_REPORT = "http://127.0.0.1:8052/api/v1/soar/report"

def soar_log(rec):
    import urllib.request
    try:
        urllib.request.urlopen(urllib.request.Request(API_REPORT, json.dumps(rec, default=str).encode(),
                               {"Content-Type": "application/json"}), timeout=5).read()
    except Exception as exc:
        print("report-back to the HydraPoT API failed:", exc, flush=True)

def techs(s):
    import re
    seen, out = set(), []
    txt = str(s or "")
    ids = re.findall(r'"technique_id":\s*"([^"]+)"', txt) or re.findall(r"T\d{4}(?:\.\d{3})?", txt)
    for t in ids:
        if t in seen: continue
        seen.add(t)
        m = CAT.get(t) or CAT.get(t.split(".")[0]) or {}
        out.append({"id": t, "name": m.get("name", ""), "tactic": m.get("tactic", "")})
    return out

DANGER = ("xmrig", "/dev/tcp", "crontab", "authorized_keys", "rm -rf", "ufw disable", "history -c",
          "/etc/shadow", "chmod +x", "nohup", "pkill", "wget http", "curl -s http", ".aws/credentials")

def chain(raw):
    try: cmds = json.loads(raw) if isinstance(raw, str) else (raw or [])
    except ValueError: cmds = []
    out = []
    for c in cmds:
        cmd = str(c.get("command", ""))
        out.append({"n": c.get("sequence"), "cmd": cmd, "tid": c.get("technique_id") or "",
                    "tech": c.get("technique") or "", "agent": (c.get("operational") or {}).get("agent", ""),
                    "danger": any(x in cmd for x in DANGER)})
    return out

def chain_text(items, limit=12):
    keep = [i for i in items if i["danger"] or i["tid"]][:limit]
    return "\n".join(("! " if i["danger"] else "  ") + f'{i["n"]}. {i["cmd"][:60]}' + (f'  [{i["tid"]}]' if i["tid"] else "") for i in keep)

def feed_add(values, why):
    """Auto-blocklist: IPs, hashes, URLs and domains the playbook extracted."""
    import re
    n = 0
    for v in values:
        v = str(v).strip()
        if not v or v in FEED: continue
        kind = ("ip" if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v) else
                "hash" if re.fullmatch(r"[0-9a-fA-F]{32,64}", v) else
                "url" if v.startswith("http") else "domain" if re.fullmatch(r"[\w.-]+\.[a-z]{2,}", v) else "")
        if not kind: continue
        FEED[v] = {"type": kind, "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "why": why}
        n += 1
    return n

def feed_text():
    head = ["# HydraPoT threat feed: indicators extracted from attacker sessions",
            f"# generated {datetime.now():%Y-%m-%d %H:%M:%S}  entries {len(FEED)}",
            "# pull this URL from any firewall, proxy or EDR that accepts a plain-text blocklist"]
    return "\n".join(head + [f"{v}  # {m['type']} {m['first_seen']} {m['why']}" for v, m in FEED.items()]) + "\n"

def canary_forward(hit):
    import threading, urllib.request
    def go():
        try:
            urllib.request.urlopen(urllib.request.Request(N8N_CANARY, json.dumps(hit).encode(),
                                   {"Content-Type": "application/json"}), timeout=10).read()
        except Exception as exc:
            print("canary forward failed:", exc, flush=True)
    threading.Thread(target=go, daemon=True).start()

PAGE = open(os.path.join(os.path.dirname(__file__), "page.html")).read()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, body, ctype):
        self.send_response(200); self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try: d = json.loads(self.rfile.read(n) or b"{}")
        except ValueError: d = {}
        d["at"] = datetime.now().strftime("%H:%M:%S")
        d["ts"] = datetime.now().timestamp()
        d["techniques"] = techs(d.get("techniques"))
        import re
        d["chain"] = chain(d.get("commands"))
        d["commands"] = None
        d["iocs"] = list(dict.fromkeys(re.findall(r'"value":\s*"([^"]+)"', str(d.get("iocs") or ""))))[:6]
        if self.path.startswith("/soc") and d.get("source") == "hydrapot":
            # HydraPoT's own soc channel: the incident appears at once; n8n adds enrichment to it later
            if not any(i.get("key") == d.get("key") for i in BOX["soc"]):
                BOX["soc"].append({**d, "decision": "", "labels": ""})
            self._send(b'{"ok":true}', "application/json"); return
        if self.path.startswith("/blocklist"):
            token = open(os.path.join(os.path.dirname(__file__), ".canary_token")).read().strip() if os.path.exists(os.path.join(os.path.dirname(__file__), ".canary_token")) else "-"
            # our own bait link and link-local metadata addresses are not attacker infrastructure
            vals = [v for v in d.get("iocs") or [] if token not in v and "169.254." not in v and "w3.org" not in v]
            added = feed_add([d.get("attacker_ip")] + vals, "alert " + str(d.get("key") or "")[-12:])
            soar_log({"type": "blocklist", "key": d.get("key"), "added": added, "total": len(FEED), "at": d["at"], "ts": d["ts"]})
            self._send(json.dumps({"ok": True, "added": added, "total": len(FEED)}).encode(), "application/json"); return
        if self.path.startswith("/canary-report"):
            soar_log({"type": "canary_report", "token": d.get("token"), "teams": d.get("teams"), "at": d["at"], "ts": d["ts"]})
            self._send(b'{"ok":true}', "application/json"); return
        if self.path.startswith("/reset"):
            BOX["soc"].clear(); BOX["firewall"].clear(); BOX["canary"].clear(); FEED.clear()
        elif self.path.startswith("/report"):
            soar_log({"type": "report", "key": d.get("key"), "teams": d.get("teams"), "at": d["at"], "ts": d["ts"]})
        else:
            if self.path.startswith("/firewall"):
                soar_log({"type": "firewall", "title": d.get("title"), "detail": d.get("detail"), "at": d["at"], "ts": d["ts"]})
            else:
                soar_log({"type": "incident", "key": d.get("key"), "title": d.get("title"), "attacker_ip": d.get("attacker_ip"),
                          "techniques": [t["id"] for t in d["techniques"]], "iocs": d["iocs"],
                          "labels": [x for x in str(d.get("labels") or "").split("|") if x], "decision": d.get("decision"),
                          "block": d.get("block"), "abuse": d.get("abuse"), "vt": d.get("vt"), "ticket": d.get("ticket"),
                          "at": d["at"], "ts": d["ts"]})
            ex = next((i for i in BOX["soc"] if i.get("key") == d.get("key")), None) if self.path.startswith("/soc") else None
            if ex is not None:                 # enrich the incident HydraPoT already opened
                ex.update({k: v for k, v in d.items() if v not in (None, "", [], {})})
            else:
                BOX["firewall" if self.path.startswith("/firewall") else "soc"].append(d)
        print(self.path, d, flush=True)
        resp = {"ok": True}
        if d.get("chain"): resp["killchain"] = chain_text(d["chain"])
        self._send(json.dumps(resp).encode(), "application/json")
    def do_GET(self):
        if self.path.startswith("/blocklist.txt"):
            self._send(feed_text().encode(), "text/plain; charset=utf-8")
        elif self.path.startswith("/canary/"):
            # The attacker opened the bait on their own machine: this request carries THEIR address.
            h = self.headers
            hit = {"token": self.path.split("/canary/")[1].split("?")[0], "ip": self.client_address[0],
                   "forwarded_for": h.get("X-Forwarded-For", ""), "user_agent": h.get("User-Agent", ""),
                   "language": h.get("Accept-Language", ""), "at": datetime.now().strftime("%H:%M:%S"),
                   "ts": datetime.now().timestamp()}
            BOX["canary"].append(hit)
            soar_log({"type": "canary", **hit})
            canary_forward(hit)
            self._send(b"<html><body>Restoring archive... please wait.</body></html>", "text/html")
        elif self.path.startswith("/data"):
            self._send(json.dumps({"now": datetime.now().timestamp(), **BOX,
                                   "feed": [{"value": k, **v} for k, v in FEED.items()]}).encode(), "application/json")
        else:
            self._send(PAGE.encode(), "text/html; charset=utf-8")

ThreadingHTTPServer(("0.0.0.0", 8099), H).serve_forever()

"""
threat_intel/ioc/export.py -- Writing an IOCStore out: JSON, CSV and a STIX 2.1 bundle.

Part of threat_intel.ioc_extractor, which callers import.
"""
import csv
import json
import re
import uuid
from datetime import datetime, timezone
from threat_intel.ioc.extract import IOCStore

# ── exporters ─────────────────────────────────────────────────────────────────

def to_json(store: IOCStore, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(store.records(), f, indent=2, ensure_ascii=False)
    return path


def to_csv(store: IOCStore, path: str):
    fields = ["type", "value", "count", "session_count", "max_fi",
              "first_seen", "last_seen", "src_ips", "sample_context"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in store.records():
            row = dict(r)
            row["src_ips"] = ";".join(r["src_ips"])
            w.writerow(row)
    return path


# STIX type mapping — bare-minimum STIX 2.1 indicators so the feed is ingestible
def _stix_str(v) -> str:
    """Escape a value for a STIX pattern string literal.

    STIX patterning quotes literals in single quotes, so a backslash and a
    single quote both have to be escaped — backslash FIRST, or the escape
    character introduced for the quote gets escaped again. Only `url` and
    `email` did this before, which left credentials like
    `root:asdfghjkl;'` producing a pattern with unbalanced quotes.
    """
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def _stix_ts(v) -> str:
    """Normalise a timestamp to the RFC3339 form STIX 2.1 requires.

    IOC records carry `first_seen` in SQLite's "YYYY-MM-DD HH:MM:SS" form.
    Passing that straight into `valid_from` made every indicator invalid —
    stix2.parse() rejected 14,017 of 14,017 objects, so the bundle would not
    open in a STIX visualizer at all. Anything unparseable falls back to the
    caller's `now`, which is always well-formed.
    """
    from datetime import datetime, timezone
    if not v:
        return ""
    if isinstance(v, datetime):
        dt = v
    else:
        text = str(v).strip().replace("Z", "").replace("T", " ")
        dt = None
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if dt is None:
            return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_STIX_PATTERN = {
    "ipv4":   lambda v: f"[ipv4-addr:value = '{_stix_str(v)}']",
    "ipv6":   lambda v: f"[ipv6-addr:value = '{_stix_str(v)}']",
    "url":    lambda v: f"[url:value = '{_stix_str(v)}']",
    "domain": lambda v: f"[domain-name:value = '{_stix_str(v)}']",
    "md5":    lambda v: f"[file:hashes.'MD5' = '{_stix_str(v)}']",
    "sha1":   lambda v: f"[file:hashes.'SHA-1' = '{_stix_str(v)}']",
    "sha256": lambda v: f"[file:hashes.'SHA-256' = '{_stix_str(v)}']",
    "email":  lambda v: f"[email-addr:value = '{_stix_str(v)}']",
    # cve has no standard STIX Cyber Observable type — falls through to the
    # generic x-honeypot pattern below, same as wallets/credentials.
}


def to_stix(store_or_records, path: str):
    """Minimal STIX 2.1 bundle of indicator SDOs. Wallets/credentials have no
    standard STIX object type, so they're emitted as generic indicators with a
    custom pattern comment rather than skipped.

    Accepts either a live IOCStore or a plain list
    of already-computed record dicts (IOCStore.records()'s own output shape —
    the dashboard's Threat Intel page caches just the records, since an
    IOCStore itself isn't JSON-serializable into a browser-side dcc.Store)."""
    records = store_or_records.records() if hasattr(store_or_records, "records") else store_or_records
    # A STIX `indicator` asserts "this observable indicates compromise".
    # google.com does not, however genuinely the honeypot saw an attacker curl
    # it -- shipping it would make every consuming SIEM alert on google.com.
    # The observation is not lost: the command itself stays in the session log
    # and in /sessions/{id}. This feed carries indicators, not observations.
    records = [r for r in records if not r.get("benign")]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects = []
    for r in records:
        t, v = r["type"], r["value"]
        patt_fn = _STIX_PATTERN.get(t)
        pattern = patt_fn(v) if patt_fn else f"[x-honeypot:{t} = '{_stix_str(v)}']"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"{t}: {v}",
            "description": f"Observed {r['count']}x across {r['session_count']} "
                           f"honeypot session(s); max FI {r['max_fi']}.",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": _stix_ts(r.get("first_seen")) or now,
            "labels": [f"honeypot-observed", f"ioc-{t}"],
        })
    # ── attack-pattern objects + relationships ───────────────────────────
    # A bundle of indicators alone has no edges, so a STIX visualizer renders
    # it as an unconnected dot cloud ("Relationships: 0"). Every IOC here was
    # observed in a command HydraPoT had already mapped to an ATT&CK technique,
    # so emitting those techniques as attack-pattern SDOs and linking each
    # indicator to them with an `indicates` SRO turns the same data into a
    # graph: C2 address -> Ingress Tool Transfer <- payload URL.
    #
    # A deterministic UUIDv5 keeps one attack-pattern per technique across
    # re-exports, so bundles merged in a TIP do not accumulate duplicates.
    _AP_NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
    ap_ids, ap_objs, rels = {}, [], []
    try:
        from threat_intel.mitre_mapper import _load_catalog
        catalog = _load_catalog()
    except Exception:
        catalog = {}

    for ind, r in zip(objects, records):
        for tid in (r.get("techniques") or []):
            if tid not in ap_ids:
                meta = catalog.get(tid) or {}
                apid = f"attack-pattern--{uuid.uuid5(_AP_NS, tid)}"
                ap_ids[tid] = apid
                ap_objs.append({
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": apid,
                    "created": now,
                    "modified": now,
                    "name": meta.get("name") or tid,
                    "external_references": [{
                        "source_name": "mitre-attack",
                        "external_id": tid,
                        "url": meta.get("url")
                               or f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}",
                    }],
                })
            rels.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": "indicates",
                "source_ref": ind["id"],
                "target_ref": ap_ids[tid],
            })

    # ── identity: who observed all this ──────────────────────────────────
    # Every SDO gets created_by_ref, which is both correct STIX provenance and
    # the thing that stops a merged bundle losing track of its source.
    ident_id = f"identity--{uuid.uuid5(_AP_NS, 'hydrapot-sensor')}"
    identity = {
        "type": "identity", "spec_version": "2.1", "id": ident_id,
        "created": now, "modified": now,
        "name": "HydraPoT SSH honeypot",
        "identity_class": "system",
        "description": "Multi-agent SSH honeypot; indicators are observations "
                       "of attacker behaviour, not curated threat intel.",
    }
    for o in objects + ap_objs:
        o["created_by_ref"] = ident_id

    # ── malware: payload files seen being fetched ────────────────────────
    # Real filenames pulled out of observed download URLs. `is_family` is
    # false and malware_types is "unknown" on purpose: we saw the honeypot
    # asked to download these, we did not execute or classify them, so naming
    # a family would be an assertion the data does not support.
    # Two ways a URL names a payload, because extension alone misses the most
    # important one: the top download in this corpus is `/.x15cache`, which has
    # no extension at all.
    #   (a) the host is a BARE IP — legitimate sites use domain names, droppers
    #       hardcode addresses, so any file fetched from a raw IP is a payload;
    #   (b) any host, but the filename carries a payload extension
    #       (covers y2khom3.evonet.ro/unixcod.tar.gz).
    # Directory URLs and well-known sites (nmap.org, schema.org) fall out.
    _URL_PARTS = re.compile(r"^\w+://([^/]+)(/.*)?$", re.I)
    _BARE_IP_HOST = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$")
    _PAYLOAD_EXT = re.compile(
        r"\.(?:sh|arm[0-9]?|x86(?:_64)?|mips|mpsl|ppc|m68k|arc|bin|elf|"
        r"tar|gz|tgz|txt|py|pl)$", re.I)

    def _payload_name(url: str):
        m = _URL_PARTS.match(str(url or ""))
        if not m:
            return None
        host, path = m.group(1), (m.group(2) or "")
        name = path.rstrip("/").rsplit("/", 1)[-1] if path.strip("/") else ""
        if not name or len(name) > 64:
            return None
        if _BARE_IP_HOST.match(host) or _PAYLOAD_EXT.search(name):
            return name
        return None
    mal_ids, mal_objs = {}, []
    for ind, r in zip(objects, records):
        if r.get("type") != "url":
            continue
        fname = _payload_name(r.get("value"))
        if not fname:
            continue
        if fname not in mal_ids:
            mid = f"malware--{uuid.uuid5(_AP_NS, 'payload:' + fname)}"
            mal_ids[fname] = mid
            mal_objs.append({
                "type": "malware", "spec_version": "2.1", "id": mid,
                "created": now, "modified": now,
                "created_by_ref": ident_id,
                "name": fname,
                "is_family": False,
                "malware_types": ["unknown"],
                "description": f"Payload file requested from attacker-controlled "
                               f"infrastructure and observed by the honeypot. "
                               f"Not executed or classified.",
            })
        rels.append({
            "type": "relationship", "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now, "modified": now, "created_by_ref": ident_id,
            "relationship_type": "indicates",
            "source_ref": ind["id"], "target_ref": mal_ids[fname],
        })
        # the payload is delivered by whatever techniques that command used
        for tid in (r.get("techniques") or []):
            if tid in ap_ids:
                rels.append({
                    "type": "relationship", "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid4()}",
                    "created": now, "modified": now, "created_by_ref": ident_id,
                    "relationship_type": "uses",
                    "source_ref": mal_ids[fname], "target_ref": ap_ids[tid],
                })

    objects = [identity] + objects + ap_objs + mal_objs + rels
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    return path

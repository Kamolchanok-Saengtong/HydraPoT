"""
threat_intel/ioc/false_positives.py -- Values that look like IOCs but are not: MISP warninglists (well-known
benign only) and IANA's TLD list, cached on disk.

Part of threat_intel.ioc_extractor, which callers import.
"""
import json
import os

# threat_intel/.fp_cache, where it was before the split: a new path re-downloads every list
_FP_CACHE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".fp_cache")
_MISP_BASE = ("https://raw.githubusercontent.com/MISP/misp-warninglists/"
              "main/lists/{}/list.json")
# Only lists that describe "well-known benign", never "known malicious".
_MISP_LISTS = {
    "public-dns-v4":  ("ipv4",),
    "public-dns-v6":  ("ipv6",),
    "cisco_top1000":  ("domain", "url"),
    "cisco_top10k":   ("domain", "url"),
    # RFC 6761 special-use names: example, example.com/.net/.org, localhost,
    # invalid, test. These were a hand-written set here until MISP was checked
    # and found to publish exactly them -- the reserved list belongs to the
    # RFC, not to us.
    "rfc6761":        ("domain", "url", "email"),
    # ── hashes that are not indicators ──────────────────────────────────
    "nioc-filehash":  ("md5", "sha1", "sha256"),   # 197k known-benign files
    # MISP's own list of "hashes often included in IOC lists but are false
    # positives" -- written for exactly the problem this layer solves.
    "ti-falsepositives":         ("md5", "sha1", "sha256"),   # 24,645
    "common-ioc-false-positive": ("md5", "sha1", "sha256"),   #     69
    "empty-hashes":              ("md5", "sha1", "sha256"),   #      6
    # EICAR is the industry-standard antivirus TEST file. Its hash appearing
    # in a capture means someone tested a scanner, not that malware ran.
    "eicar.com":                 ("md5", "sha1", "sha256"),   #     15
}

# Public suffixes (`co.uk`, `com.br`). A bare suffix is not a domain -- but
# `evil.co.uk` IS one, so these must match EXACTLY. Every other suppression
# list matches the registrable parent too, which here would delete every
# domain under every ccTLD.
_EXACT_ONLY = {"second-level-tlds": ("domain", "url")}

# TWO POOLS, because the lists mean two different things.
#
#   SUPPRESS  the observable is not a real observation at all -- an RFC 6761
#             placeholder, a hash of a known-benign file. Dropped during
#             extraction.
#   FLAG      the observable is real but well known -- google.com, 8.8.8.8.
#             Kept, marked `benign`, and left for the reader to judge. An
#             attacker curling google.com IS something the honeypot saw.
#
# Getting this backwards would either inflate the totals with placeholders or
# silently delete real traffic, so which list does which is explicit.
_SUPPRESS_LISTS = ("rfc6761", "nioc-filehash", "ti-falsepositives",
                   "common-ioc-false-positive", "empty-hashes", "eicar.com")

# Consulted and deliberately NOT used, with the reason, so the choice is not
# mistaken for an oversight:
#   dynamic-dns (45k)     botnets run their C2 on dynamic-DNS providers; this
#                         capture's own Mirai C2 sits on one.
#   vpn-ipv4/6, tor-exit  attackers connect through them. That is the traffic.
#   hetzner, linode, aws, icloud-private-relay, and 40 other cloud ranges
#                         attackers rent VPSs there.
#   *-scanning (88 lists) Shodan, Censys, Rapid7 and friends scan this
#                         honeypot. Suppressing them would delete the single
#                         most common thing it observes.
#   disposable-email      an attacker using a throwaway provider is a signal,
#                         not noise.
# The rule underneath all of them: a list may only suppress when the entry
# cannot be attacker infrastructure. "Well-known" is not the same as "benign".
_SUPPRESS_TYPES = ("domain", "url", "email", "md5", "sha1", "sha256")
_TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"

# Enough to keep domain extraction sane when the IANA list cannot be fetched.
_TLD_FALLBACK = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "us", "uk",
    "de", "fr", "nl", "ru", "cn", "jp", "br", "in", "au", "ca", "ch", "it",
    "es", "se", "no", "pl", "cz", "tr", "kr", "tw", "hk", "sg", "th", "vn",
    "id", "my", "ph", "info", "biz", "name", "pro", "xyz", "top", "site",
    "online", "club", "shop", "app", "dev", "cloud", "tech", "space", "live",
    "icu", "cc", "tv", "me", "ws", "su", "ua", "ir", "il", "za", "mx", "ar",
    "cl", "pe", "nz", "be", "at", "dk", "fi", "gr", "pt", "ro", "hu", "bg",
    "sk", "lt", "lv", "ee", "by", "kz", "eu", "asia", "mobi", "onion",
}

_fp_state = {"loaded": False, "sets": {}, "tlds": None}


def _fp_fetch(url: str, cache_name: str) -> bytes:
    """Fetch with an on-disk cache. Network failure falls back to the cache;
    no cache returns b"" so the caller can no-op."""
    import urllib.request
    os.makedirs(_FP_CACHE, exist_ok=True)
    path = os.path.join(_FP_CACHE, cache_name)
    if os.path.exists(path):
        try:
            return open(path, "rb").read()
        except OSError:
            pass
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "HydraPoT"})
        data = urllib.request.urlopen(req, timeout=30).read()
        with open(path, "wb") as f:
            f.write(data)
        return data
    except Exception:
        return b""


def load_fp_lists(force: bool = False) -> dict:
    """Load MISP warninglists + the IANA TLD list. Cached in-process."""
    if _fp_state["loaded"] and not force:
        return _fp_state
    sets = {}
    for name, types in _MISP_LISTS.items():
        raw = _fp_fetch(_MISP_BASE.format(name), f"{name}.json")
        if not raw:
            continue
        try:
            entries = json.loads(raw).get("list") or []
        except Exception:
            continue
        vals = {str(e).lower() for e in entries}
        prefix = "_suppress_" if name in _SUPPRESS_LISTS else ""
        for t in types:
            sets.setdefault(prefix + t, set()).update(vals)
    for name, types in _EXACT_ONLY.items():
        raw = _fp_fetch(_MISP_BASE.format(name), f"{name}.json")
        if not raw:
            continue
        try:
            entries = json.loads(raw).get("list") or []
        except Exception:
            continue
        vals = {str(e).lower() for e in entries}
        for t in types:
            sets.setdefault("_exact_" + t, set()).update(vals)
    raw = _fp_fetch(_TLD_URL, "tlds.txt")
    tlds = None
    if raw:
        try:
            tlds = {ln.strip().lower() for ln in raw.decode().splitlines()
                    if ln.strip() and not ln.startswith("#")}
        except Exception:
            tlds = None
    _fp_state.update({"loaded": True, "sets": sets, "tlds": tlds or set(_TLD_FALLBACK)})
    return _fp_state


def is_valid_tld(value: str) -> bool:
    """Does this hostname end in a real IANA-delegated TLD?

    Without this `rpc.idmapd`, `libnss.so`, `foo.bar` all register as domains.
    An empty/unavailable TLD set returns True so the filter never silently
    deletes every domain.
    """
    st = load_fp_lists()
    tlds = st.get("tlds")
    if not tlds:
        return True
    last = str(value).strip().lower().rstrip(".").split(".")[-1]
    return last in tlds


def is_suppressed(ioc_type: str, value: str) -> bool:
    """Should this observable be dropped during extraction?

    True only for the types listed in _SUPPRESS_TYPES: an RFC 6761
    placeholder or a known-benign file hash is not an observation at all.
    Popularity lists (cisco/dns) still only FLAG -- `google.com` in an
    attacker's command is a real thing the honeypot saw.
    """
    if ioc_type not in _SUPPRESS_TYPES:
        return False
    st = load_fp_lists()
    pool = st["sets"].get("_suppress_" + ioc_type)
    if not pool:
        return False
    v = str(value).strip().lower()
    if ioc_type in ("domain", "url", "email"):
        host = v.split("://")[-1].split("/")[0].split(":")[0].rsplit("@", 1)[-1]
        host = host.rstrip(".")
        # exact-match pool first: a bare public suffix is not a domain, but
        # anything registered under it is.
        if host in (st["sets"].get("_exact_" + ioc_type) or ()):
            return True
        parts = host.split(".")
        return any(".".join(parts[i:]) in pool for i in range(len(parts)))
    return v in pool


def is_known_benign(ioc_type: str, value: str) -> bool:
    """True when MISP's warninglists say this observable is well-known benign.

    Checks the registrable parent too, so `www.google.com` is caught by an
    entry for `google.com`.
    """
    st = load_fp_lists()
    pool = st["sets"].get(ioc_type)
    v = str(value).strip().lower()
    if ioc_type in ("domain", "url"):
        host = v.split("://")[-1].split("/")[0].split(":")[0].rstrip(".")
        pool = st["sets"].get("domain") or set()
        parts = host.split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in pool:
                return True
        return host in pool
    if not pool:
        return False
    return v in pool

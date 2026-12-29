"""
threat_intel/ioc/extract.py -- Finding IOCs in text, and collecting them per session into an IOCStore.

Part of threat_intel.ioc_extractor, which callers import.
"""
import functools
from urllib.parse import unquote, urlparse
from threat_intel.ioc.false_positives import is_known_benign, is_suppressed, is_valid_tld
from threat_intel.ioc.patterns import _DOMAIN_IGNORE, _DOMAIN_IGNORE_SUFFIX, _FILE_EXT_TLDS, _GROUP, _PROTO_START, _RE, _RE_DEFANGED, _can_match, _is_public_ip, _refang, _val

def extract_from_text(text: str, _depth: int = 0) -> list:
    """Return [(ioc_type, value), ...] found in a single string. Longest/most
    specific patterns first so a sha256 isn't also reported as md5, etc.

    Also matches defanged IOCs (hxxp://, 1[.]2[.]3[.]4, user[at]domain[.]com)
    and refangs them into the same bucket as a plain match, and re-scans a
    matched URL's percent-decoded form once for an IOC hiding in a
    redirector/proxy's query string (?url=http%3A%2F%2Fevil.com%2Fx.sh).
    `_depth` bounds that recursion since this processes attacker-controlled
    input — it must not be able to make this call itself unboundedly."""
    if not text or _depth > 2:
        return []
    found = []
    seen = set()
    low = text.lower()          # for the literal pre-checks, computed once

    def add(t, v):
        if is_suppressed(t, v):
            return
        key = (t, v)
        if key not in seen:
            seen.add(key)
            found.append((t, v))

    # URLs first (so their host isn't separately double-counted as a domain)
    url_spans = []

    def _consider_url(raw):
        """Reject a URL whose host is a fake/reserved-placeholder domain —
        the same is_valid_tld()/_DOMAIN_IGNORE checks the domain and email
        paths already apply. A bare-IP host has no TLD to check and is
        validated separately where ipv4/ipv6 IOCs are extracted, so it's
        exempt here."""
        v = raw.rstrip('.,);')
        host = (urlparse(v).hostname or "").lower().rstrip('.')
        if host and ':' not in host and not _RE["ipv4"].fullmatch(host):
            if host in _DOMAIN_IGNORE or host.endswith(_DOMAIN_IGNORE_SUFFIX):
                return None
            if not is_valid_tld(host):
                return None
        return v

    def _add_url(raw):
        v = _consider_url(raw)
        if not v:
            return
        add("url", v)
        decoded = unquote(v)
        if decoded == v:
            return
        # A redirector/proxy URL often hides its real target percent-encoded
        # in a query parameter (?url=http%3A%2F%2Fevil.com%2Fx.sh). The url
        # regex applied to the whole decoded string would just re-swallow it
        # as one big match (its char class doesn't stop at an embedded
        # "http://"), so instead look for a SECOND protocol marker further in
        # and isolate + extract just that nested URL on its own.
        starts = [m.start() for m in _PROTO_START.finditer(decoded)]
        for pos in starts[1:]:
            nested = _RE["url"].match(decoded, pos)
            if nested:
                for t, dv in extract_from_text(nested.group(0), _depth + 1):
                    add(t, dv)

    if _can_match(low, "url"):
        for m in _RE["url"].finditer(text):
            _add_url(m.group(0))
            url_spans.append((m.start(), m.end()))
    if _can_match(low, "url", defanged=True) or "hxxp" in low:
        for m in _RE_DEFANGED["url"].finditer(text):
            _add_url(_refang(m.group(0)))
            url_spans.append((m.start(), m.end()))

    def _inside_url(pos):
        return any(a <= pos < b for a, b in url_spans)

    # Emails next (so an email's domain half isn't separately double-counted
    # as a bare "domain", same reasoning as URLs above)
    def _consider_email(raw):
        """Reject an email whose domain half isn't a real one — same checks
        the bare-domain path below already applies. Without this,
        `jdoe@machine.example`/`user@x.test` (RFC 5322's own illustrative
        examples, `.example`/`.test` are IANA-reserved, never delegated)
        extracted as real observables 63 times against a clean baseline."""
        v = raw.lower()
        domain = v.rsplit("@", 1)[-1]
        if domain in _DOMAIN_IGNORE or domain.endswith(_DOMAIN_IGNORE_SUFFIX):
            return None
        if not is_valid_tld(domain):
            return None
        return v

    email_spans = []
    if _can_match(low, "email"):
        for m in _RE["email"].finditer(text):
            email_spans.append((m.start(), m.end()))
            v = _consider_email(m.group(0))
            if v:
                add("email", v)
    if _can_match(low, "email", defanged=True):
        for m in _RE_DEFANGED["email"].finditer(text):
            email_spans.append((m.start(), m.end()))
            v = _consider_email(_refang(m.group(0)))
            if v:
                add("email", v)

    def _inside_email(pos):
        return any(a <= pos < b for a, b in email_spans)

    if _can_match(low, "cve"):
        for m in _RE["cve"].finditer(text):
            add("cve", m.group(0).upper())

    for t in ("sha256", "sha1", "md5"):
        for m in _RE[t].finditer(text):
            h = _val(m, t).lower()
            # A digest is effectively uniform over the 16 hex symbols, so the
            # two shapes below are not short hashes -- they are not hashes.
            # Structural, not a blacklist: no value is named.
            #   no a-f at all:  a pure-decimal run. P = (10/16)^32 = 1.4e-7
            #                   for MD5, 4.6e-9 for SHA-1, 2e-14 for SHA-256.
            #                   Catches "1234567890..." and binary strings.
            #   <=2 symbols:    "0110110010111001..." is a bit string printed
            #                   in a spec, not a digest.
            if not any(c in "abcdef" for c in h) or len(set(h)) <= 2:
                continue
            # An Ethereum address is 0x + 40 hex, which is exactly SHA-1's
            # length. msticpy's hash pattern uses a non-hex character as its
            # delimiter and `x` qualifies, so `0x742d..` reported the address
            # as a hash as well. The 0x prefix settles which it is.
            start = m.start(_GROUP[t]) if _GROUP.get(t) else m.start()
            if t == "sha1" and text[max(0, start - 2):start].lower() == "0x":
                continue
            add(t, h)

    for t in ("wallet_btc", "wallet_eth", "wallet_xmr"):
        if not _can_match(low, t):
            continue
        for m in _RE[t].finditer(text):
            add(t, m.group(0))

    for m in _RE["ipv4"].finditer(text):
        v = m.group(0)
        if _is_public_ip(v):
            add("ipv4", v)
    for m in _RE_DEFANGED["ipv4"].finditer(text):
        v = _refang(m.group(0))
        if _is_public_ip(v):
            add("ipv4", v)
    for m in _RE["ipv6"].finditer(text):
        v = m.group(0)
        if _is_public_ip(v):
            add("ipv6", v)

    def _consider_domain(raw, pos):
        v = raw.lower().rstrip('.')
        if _inside_url(pos) or _inside_email(pos):
            return
        # `vm.nr_hugepages` is one identifier, not host `vm.nr`; `/var/run/gcc.pid`
        # is a path component. A host is neither glued to more name nor after a slash.
        end = pos + len(raw)
        if (end < len(text) and (text[end].isalnum() or text[end] in "_-")) \
                or (pos > 0 and text[pos - 1] == "/"):
            return
        if v in _DOMAIN_IGNORE or v.endswith(_DOMAIN_IGNORE_SUFFIX):
            return
        # skip things that are actually IPs
        if _RE["ipv4"].fullmatch(v):
            return
        # The regex accepts any 2-24 char final label, so `rpc.idmapd`,
        # `libnss.so` and `foo.bar` all look like domains. Require a real
        # IANA-delegated TLD. `rpc.idmapd` alone was 131 false observations.
        if not is_valid_tld(v):
            return
        # skip filenames whose "TLD" is really a file/script/unit extension
        if v.rsplit(".", 1)[-1] in _FILE_EXT_TLDS:
            return
        add("domain", v)

    for m in _RE["domain"].finditer(text):
        _consider_domain(m.group(0), m.start())
    for m in _RE_DEFANGED["domain"].finditer(text):
        _consider_domain(_refang(m.group(0)), m.start())

    return found


class IOCStore:
    """Aggregates indicators with metadata across many events."""

    def __init__(self):
        # key=(type,value) -> record
        self._iocs = {}

    def add(self, ioc_type, value, *, session_id=None, src_ip=None,
            timestamp=None, fi=0, context=None, techniques=None):
        key = (ioc_type, value)
        rec = self._iocs.get(key)
        if rec is None:
            rec = {
                "type": ioc_type, "value": value, "count": 0,
                "first_seen": timestamp, "last_seen": timestamp,
                "sessions": set(), "src_ips": set(), "max_fi": 0,
                "sample_context": context,
                # ATT&CK techniques of the commands this IOC appeared in.
                # Carried so to_stix() can emit attack-pattern objects and
                # indicator->attack-pattern relationships; without them a STIX
                # bundle is a flat list and a visualizer draws 0 edges.
                "techniques": set(),
            }
            self._iocs[key] = rec
        rec["count"] += 1
        if session_id:
            rec["sessions"].add(session_id)
        if src_ip:
            rec["src_ips"].add(src_ip)
        if timestamp:
            if not rec["first_seen"] or timestamp < rec["first_seen"]:
                rec["first_seen"] = timestamp
            if not rec["last_seen"] or timestamp > rec["last_seen"]:
                rec["last_seen"] = timestamp
        rec["max_fi"] = max(rec["max_fi"], fi or 0)
        if techniques:
            rec["techniques"].update(t for t in techniques if t)

    def records(self):
        out = []
        for rec in self._iocs.values():
            r = dict(rec)
            r["sessions"] = sorted(r["sessions"])
            r["src_ips"] = sorted(r["src_ips"])
            r["techniques"] = sorted(r.get("techniques") or [])
            r["session_count"] = len(r["sessions"])
            # Flag, don't drop. A suppressed IOC is still something the
            # honeypot genuinely saw; hiding it from the table is a display
            # decision, and silently deleting it would make the totals lie.
            try:
                r["benign"] = is_known_benign(r["type"], r["value"])
            except Exception:
                r["benign"] = False
            out.append(r)
        # most-seen, highest-severity first
        out.sort(key=lambda r: (r["max_fi"], r["count"]), reverse=True)
        return out

    def __len__(self):
        return len(self._iocs)


@functools.lru_cache(maxsize=262_144)
def _extract_cached(text: str) -> tuple:
    # Attackers repeat commands heavily (1M rows, 16k distinct in a load test),
    # so extracting once per distinct text instead of once per row is ~60x less
    # regex work on a big capture. Sized like the MITRE tag cache: an LRU
    # smaller than the working set evicts everything before it is reused.
    return tuple(extract_from_text(text))


def build_iocs(session_rows, auth_rows=None) -> IOCStore:
    """Extract + aggregate IOCs from session command logs and (optionally) auth
    logs. `session_rows` = list of dicts with cmd/src_ip/session_id/
    fi_score/timestamp. `auth_rows` = list of dicts with username/password/
    src_ip/timestamp."""
    store = IOCStore()

    for r in session_rows or []:
        sid = r.get("session_id")
        ip = r.get("src_ip")
        ts = r.get("timestamp")
        fi = r.get("fi_score", 0) or 0
        # only what the attacker sent: the response is this honeypot's own text
        # (fake banners, listings, addresses), never evidence about them
        cmd = r.get("cmd", "") or ""
        # Reuse whatever the row already carries; fall back to tagging live.
        techs = r.get("technique_ids")
        if not techs:
            tid = r.get("technique_id")
            techs = [tid] if tid else []
        if not techs and cmd:
            try:
                from threat_intel.mitre_mapper import tag_all
                techs = [x["technique_id"] for x in tag_all(cmd)]
            except Exception:
                techs = []

        # the attacker's own source IP is itself an IOC
        if ip and _is_public_ip(ip):
            store.add("ipv4" if ":" not in ip else "ipv6", ip,
                      session_id=sid, src_ip=ip, timestamp=ts, fi=fi,
                      context="attacker source IP", techniques=techs)

        for t, v in _extract_cached(cmd):
            store.add(t, v, session_id=sid, src_ip=ip, timestamp=ts, fi=fi,
                      context=cmd[:160], techniques=techs)

    for a in auth_rows or []:
        u = a.get("username")
        p = a.get("password")
        ip = a.get("src_ip")
        ts = a.get("timestamp")
        if u is not None and p is not None:
            store.add("credential", f"{u}:{p}", src_ip=ip, timestamp=ts, fi=0,
                      context="login attempt")
        if ip and _is_public_ip(ip):
            store.add("ipv4" if ":" not in ip else "ipv6", ip,
                      src_ip=ip, timestamp=ts, fi=0, context="auth source IP")

    return store

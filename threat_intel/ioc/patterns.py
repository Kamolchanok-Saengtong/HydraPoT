"""
threat_intel/ioc/patterns.py -- What an IOC looks like: the regexes (msticpy's, and ours for wallets,
CVEs and credentials), defanged forms, and which IPs count as public.

Part of threat_intel.ioc_extractor, which callers import.
"""
import functools
import ipaddress
import mimetypes
import re

# ── IOC patterns ─────────────────────────────────────────────────────────────
# The eight observable types below are msticpy's, copied verbatim from
# Microsoft's Sentinel Threat Intelligence Security Tools:
#
#   https://github.com/microsoft/msticpy
#   msticpy/transform/iocextract.py  (msticpy 3.0.2, MIT License)
#   Copyright (c) Microsoft Corporation.
#
# Taken rather than written so the shapes are somebody else's published,
# reviewed definitions instead of ours. Copied rather than imported because
# msticpy pulls in Azure SDKs and bokeh for a handful of regexes.
#
# msticpy publishes no pattern for a crypto wallet, a CVE id or a credential
# pair, so those three are ours and are marked as such below.
#
# Matching stays MECHANISM-BASED either way: shape, never a list of known-bad
# values, so it generalises to attackers never seen before.

# msticpy names a capture group on several patterns; take that group rather
# than the whole match, or MD5_REGEX returns its delimiter characters too.
_GROUP = {"md5": "hash", "sha1": "hash", "sha256": "hash"}

_MSTICPY_IPV4 = r"(?P<ipaddress>(?:[0-9]{1,3}\.){3}[0-9]{1,3})"
_MSTICPY_DNS = r"((?=[a-z0-9-]{1,63}\.)[a-z0-9]+(-[a-z0-9]+)*\.){1,126}[a-z]{2,63}"

_RE = {
    # ── msticpy 3.0.2 (MIT), msticpy/transform/iocextract.py ──
    "url":    re.compile(r"""
            (?P<protocol>(https?|s?ftps?|telnet|ldap|file)://)
            (?P<userinfo>([a-z0-9-._~!$&\'()*+,;=:]|%[0-9A-F]{2})*@)?
            (?P<host>([a-z0-9-._~!$&\'()*+,;=]|%[0-9A-F]{2})*)
            (:(?P<port>\d*))?
            (/(?P<path>([^?\#"<>\s]|%[0-9A-F]{2})*/?))?
            (\?(?P<query>([a-z0-9-._~!$&'()*+,;=:/?@]|%[0-9A-F]{2})*))?
            (\#(?P<fragment>([a-z0-9-._~!$&'()*+,;=:/?@]|%[0-9A-F]{2})*))?""",
            re.I | re.X),
    "ipv4":   re.compile(_MSTICPY_IPV4),
    "ipv6":   re.compile(r"(?<![:.\w])(?:[A-F0-9]{0,4}:){2,7}[A-F0-9]{0,4}(?![:.\w])",
                         re.I),
    "domain": re.compile(_MSTICPY_DNS, re.I),
    "email":  re.compile(r"(?P<user>[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+)"
                         r"@(?P<domain>" + _MSTICPY_DNS + r")", re.I),
    # The hex lengths below are not a convention, they are fixed by the
    # algorithms' own specifications, so a 30- or 35-character run is not a
    # short hash -- it is not a hash:
    #   MD5     128-bit digest -> 32 hex   RFC 1321 §1
    #           https://www.ietf.org/rfc/rfc1321.txt
    #   SHA-1   160-bit        -> 40 hex   RFC 6234 §1
    #   SHA-256 256-bit        -> 64 hex   RFC 6234 §1
    #           https://www.ietf.org/rfc/rfc6234.txt
    "md5":    re.compile(r"(?:^|[^A-Fa-f0-9])(?P<hash>[A-Fa-f0-9]{32})(?:$|[^A-Fa-f0-9])"),
    "sha1":   re.compile(r"(?:^|[^A-Fa-f0-9])(?P<hash>[A-Fa-f0-9]{40})(?:$|[^A-Fa-f0-9])"),
    "sha256": re.compile(r"(?:^|[^A-Fa-f0-9])(?P<hash>[A-Fa-f0-9]{64})(?:$|[^A-Fa-f0-9])"),

    # ── OURS, because no permissively-licensed library publishes them. ──
    # msticpy has no wallet or CVE pattern anywhere in the package (checked
    # against 3.0.2). ioc_finder (LGPL-3.0) and InQuest's iocextract (GPL-2.0)
    # both do, but copying from either would put this file under copyleft,
    # which the project licence does not permit.
    #
    # So these four are written from each format's OWN normative definition.
    # The spec is the authority, not our observation of the corpus:
    #
    #   BTC  base58check P2PKH ('1') / P2SH ('3'), 25-34 chars, and native
    #        SegWit bech32 ('bc1'), BIP-173
    #        https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
    "wallet_btc": re.compile(r'\b(?:bc1[a-z0-9]{20,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b'),
    #   ETH  20-byte account address, hex, 0x-prefixed. Ethereum Yellow Paper
    #        §4.1; checksum casing is EIP-55, which does not change the shape.
    #        https://eips.ethereum.org/EIPS/eip-55
    "wallet_eth": re.compile(r'\b0x[a-fA-F0-9]{40}\b'),
    #   XMR  standard address: network byte 0x12 -> leading '4', then 95
    #        base58 chars total. https://monerodocs.org/public-address/standard-address/
    "wallet_xmr": re.compile(r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b'),
    #   CVE  CVE-YYYY-NNNN with 4 or more sequence digits, per the CVE
    #        Program's own ID syntax. https://www.cve.org/ResourcesSupport/FAQs
    "cve": re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.I),
}


def _val(match, ioc_type: str) -> str:
    """The observable itself, honouring msticpy's named capture groups."""
    g = _GROUP.get(ioc_type)
    return match.group(g) if g else match.group(0)


# A literal every match of that pattern MUST contain. Checking it first is
# exact -- no match can be lost -- and it is the difference between a scan and
# a hang.
#
# msticpy's EMAIL_REGEX is `(?P<user>[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+)@...`.
# The user class accepts `.`, so on text with no `@` the engine matches the
# whole string and then backtracks one character at a time looking for one.
# On a 46,925-char base64 payload from the capture that took 14.6 SECONDS;
# `"@" in text` settles it in 0.0003 ms. Same for the others: no `://`, no
# URL; no `cve`, no CVE id.
_REQUIRES = {
    "email":  ("@",),
    "url":    ("://",),
    "cve":    ("cve",),
    "wallet_eth": ("0x",),
}
_REQUIRES_DF = {
    "email": ("@", "[at]", "(at)"),
    "url":   ("://",),
}


def _can_match(text_lower: str, ioc_type: str, defanged: bool = False) -> bool:
    need = (_REQUIRES_DF if defanged else _REQUIRES).get(ioc_type)
    return True if not need else any(n in text_lower for n in need)


# ── defanged-IOC support ───────────────────────────────────────────────────────
# Attacker-fetched dropper scripts and pasted content sometimes carry IOCs in
# "defanged" form to dodge naive auto-linking/scanners: 1[.]2[.]3[.]4,
# hxxp://evil[.]com, user[at]evil[.]com. Matched with their own patterns, then
# normalised (refanged) back to the real form before being stored — so a
# defanged IOC lands in the same "ipv4"/"url"/"domain"/"email" bucket as a
# plain one, never a separate type the rest of the pipeline (STIX export,
# dashboard) would have to know about. Modeled on msticpy's IoCExtract
# (microsoft/msticpy), which does the same thing more generally.
_DOT_DF = r'(?:\[\.\]|\(\.\)|\[dot\])'
_AT_DF  = r'(?:\[at\]|\(at\))'

_RE_DEFANGED = {
    "ipv4": re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)' + _DOT_DF + r'){3}'
        r'(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'),
    "url": re.compile(r'\bhxxps?://[^\s\'"<>`]+', re.I),
    "domain": re.compile(
        r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?' + _DOT_DF + r')+'
        r'[a-z]{2,24}\b', re.I),
    "email": re.compile(
        r'\b[a-zA-Z0-9._%+-]+' + _AT_DF + r'[a-zA-Z0-9-]+(?:' + _DOT_DF +
        r'[a-zA-Z0-9-]+)*' + _DOT_DF + r'[a-zA-Z]{2,24}\b'),
}


def _refang(value: str) -> str:
    """Normalise a defanged observable back to its real form."""
    v = re.sub(r'\[\.\]|\(\.\)|\[dot\]', '.', value, flags=re.I)
    v = re.sub(r'\[at\]|\(at\)', '@', v, flags=re.I)
    v = re.sub(r'^hxxp', 'http', v, flags=re.I)
    return v


# Matches just the protocol marker, used to find a SECOND url start embedded
# further inside an already-decoded url (see _add_url below).
_PROTO_START = re.compile(r'(?:https?|ftps?)://', re.I)

# domains that are the honeypot's own noise / not attacker infrastructure
# EMPTY ON PURPOSE. Both of these held hand-written placeholder domains, and
# both now measure +0 on every corpus: MISP's rfc6761 list carries
# example.com/.net/.org and localhost, and the IANA TLD check already rejects
# .local/.test/.invalid. `company.com` and `localdomain` were never observed.
# Kept as names so a future caller has somewhere to put a value that genuinely
# has no published source.
_DOMAIN_IGNORE = frozenset()
_DOMAIN_IGNORE_SUFFIX = ()

# The empty-file hashes used to be listed here. MISP's nioc-filehash carries
# all three, so they are dropped through the same path as every other
# known-benign hash. Only the degenerate all-same-character case stays, and
# that is a shape test, not a value list -- see extract_from_text().
_EMPTY_HASHES = frozenset()

# `train.py` and `libhide.so` are files, though .py and .so are delegated TLDs.
# The extensions come from Python's own mimetypes table (filenames=() keeps the
# host's /etc/mime.types out), so no hand-written list. A bare `x.ai` or `x.me`
# is lost with them; inside a URL or an email it is still extracted.
_mime = mimetypes.MimeTypes(filenames=())
_mime.add_type("text/markdown", ".md")   # RFC 7763; older Pythons lack it, and .md is also Moldova's TLD
_FILE_EXT_TLDS = frozenset(e[1:] for e in _mime.types_map[True])



@functools.lru_cache(maxsize=8192)
def _is_public_ip(value: str) -> bool:
    """Keep only routable public IPs — private/loopback/link-local are the
    honeypot's own network, not attacker infrastructure.

    Memoised: this is a pure function of the string, and extraction calls it
    once per candidate across every row. Profiling a sensor switch showed
    78,495 calls costing 0.41s, nearly all of it ipaddress.ip_address()
    re-parsing addresses it had already seen — attacker infrastructure repeats
    constantly, so the distinct set is tiny next to the call count.
    """
    try:
        # `is_global`, not a hand-rolled union of the individual flags. The
        # flags miss ranges that are neither private nor reserved but are
        # still not routable: 100.64.0.0/10 (RFC 6598 carrier-grade NAT)
        # returned True under the old check and was recorded as attacker
        # infrastructure. `is_global` is backed by IANA's IPv4/IPv6
        # Special-Purpose Address Registries, which is the authority for
        # exactly this question.
        ip = ipaddress.ip_address(value)
        # `is_multicast` on top, because Python's is_global does not exclude
        # 224.0.0.0/4 -- multicast is globally scoped, just never a host an
        # attacker connects from.
        return ip.is_global and not ip.is_multicast
    except ValueError:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# FALSE-POSITIVE SUPPRESSION
# ══════════════════════════════════════════════════════════════════════════════
# Two independent problems, two independent fixes.
#
# 1. VALID-LOOKING BUT BENIGN. `8.8.8.8`, `google.com`, `archive.ubuntu.com`
#    are real observables, correctly extracted, and useless as indicators —
#    attackers curl them to test egress. Suppressed using MISP's warninglists,
#    which exist for exactly this and are maintained far better than a list we
#    would keep ourselves.
#
# 2. NOT A DOMAIN AT ALL. The domain regex is `(label\.)+[a-z]{2,24}`, so the
#    Linux daemon name `rpc.idmapd` parses as a domain with TLD "idmapd" — 131
#    observations of a false domain. Fixed by requiring the last label to be a
#    real IANA-delegated TLD.
#
# Both degrade safely: if the network is unavailable the cached copy is used,
# and if there is no cache the filters no-op rather than dropping real IOCs.

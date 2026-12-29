"""
threat_intel/ioc_extractor.py — extract Indicators of Compromise from honeypot logs.

Turns raw attacker activity (session command logs + auth logs) into STRUCTURED,
exportable indicators — the core of a threat-intelligence platform. Everything
here is MECHANISM-BASED: we match on what an IOC *looks like* (URL/IP/hash/
wallet shape), never on a hardcoded list of known-bad values, so it generalises
to attackers we've never seen.

Where the patterns come from
----------------------------
  ipv4 ipv6 url domain email md5 sha1 sha256
        msticpy (Microsoft Sentinel Threat Intelligence Security Tools),
        msticpy/transform/iocextract.py, v3.0.2, MIT. Copied verbatim so the
        shapes are Microsoft's published definitions, not ours.
        https://github.com/microsoft/msticpy

        The hex LENGTHS these three depend on are fixed by RFC 1321 (MD5)
        and RFC 6234 (SHA-1, SHA-256), cited beside the patterns.

  wallet cve credential
        ours. msticpy has no pattern for these, and the libraries that do
        (ioc_finder LGPL-3.0, iocextract GPL-2.0) are copyleft, so nothing
        could be copied. Written instead from each format's own normative
        spec -- BIP-173, EIP-55, the Monero address docs, the CVE Program's
        ID syntax -- each cited beside its pattern below.

  false-positive filtering
        MISP warninglists (well-known-benign only, never known-malicious) and
        IANA's TLD list. See load_fp_lists().

IOC types extracted:
  ipv4 / ipv6   — attacker source IPs + any IP referenced in a command
                  (wget/curl targets, /dev/tcp reverse shells, etc.)
  url           — http/https/ftp(s) URLs (payload downloads, C2)
  domain        — bare domains referenced in commands
  md5/sha1/sha256 — file hashes appearing in commands/output
  wallet        — BTC / ETH / Monero cryptocurrency addresses (miner configs)
  cve           — CVE identifiers referenced in commands/output (exploit tools
                  frequently name the CVE they target, e.g. log4shell scripts)
  email         — email addresses (C2 drop addresses, spam/phishing tooling)
  credential    — username:password pairs tried against the honeypot

Each indicator is aggregated with metadata: occurrence count, first/last seen,
the sessions and source IPs it appeared in, and the max FI score of the
commands it came from (a rough severity signal).

Export formats: JSON, CSV, and a minimal STIX 2.1 bundle (so the feed can be
ingested by MISP / OpenCTI / any TAXII consumer).

The code is in threat_intel/ioc/: patterns, false_positives, extract,
export. This module re-exports all of it, so callers import from here.
"""
from threat_intel.ioc.patterns import (  # noqa: F401
    _AT_DF,
    _DOMAIN_IGNORE,
    _DOMAIN_IGNORE_SUFFIX,
    _DOT_DF,
    _EMPTY_HASHES,
    _FILE_EXT_TLDS,
    _GROUP,
    _MSTICPY_DNS,
    _MSTICPY_IPV4,
    _PROTO_START,
    _RE,
    _REQUIRES,
    _REQUIRES_DF,
    _RE_DEFANGED,
    _can_match,
    _is_public_ip,
    _mime,
    _refang,
    _val,
)
from threat_intel.ioc.false_positives import (  # noqa: F401
    _EXACT_ONLY,
    _FP_CACHE,
    _MISP_BASE,
    _MISP_LISTS,
    _SUPPRESS_LISTS,
    _SUPPRESS_TYPES,
    _TLD_FALLBACK,
    _TLD_URL,
    _fp_fetch,
    _fp_state,
    is_known_benign,
    is_suppressed,
    is_valid_tld,
    load_fp_lists,
)
from threat_intel.ioc.extract import (  # noqa: F401
    IOCStore,
    _extract_cached,
    build_iocs,
    extract_from_text,
)
from threat_intel.ioc.export import (  # noqa: F401
    _STIX_PATTERN,
    _stix_str,
    _stix_ts,
    to_csv,
    to_json,
    to_stix,
)

"""What counts as real attacker traffic, as opposed to experiment runs."""

import functools
import ipaddress


# ── what counts as real attacker traffic ────────────────────────────────────
# The DB holds real honeypot traffic and experiment-sandbox runs in the SAME
# tables. Harnesses put a run label in src_ip ("hrreplay_27765", "eval_sync_on")
# where real traffic has an IP, so the label is what separates them.
#
# THIS LIVES HERE, not in hydrasentinel/data.py where it started, because it is not a
# presentation rule. Every layer that reads rows needs the same answer, and the
# ones that did not have it were shipping 83% harness traffic: /export sent
# replayed corpus to external SIEMs as observed telemetry, and /threats/iocs
# reported 72 indicators this honeypot never saw. storage.py is the one module
# all of them already import, and it pulls in no pandas.
#
# Presentation-only in effect: nothing is deleted, the sandbox's own scripts
# still read every row.

EXPERIMENT_SRC_PREFIXES = (
    "eval", "parta_", "partb_", "partc_", "hrreplay_", "bench",
    "ml4net", "quickcheck", "cloudcheck", "sanity", "smoke", "replay",
)

# Harness rows whose src_ip is a bare token rather than a prefixed label
# ("t", "x", "t1", "test"). Matched by SHAPE, not a growing list of literals: a
# real source is either a dotted IP or CyberLab's 16-char hashed identifier, so
# anything non-numeric and shorter than 6 characters is a label somebody typed.
# The public resolvers appear as test TARGETS; none of them ever opens an SSH
# connection to a honeypot.
HARNESS_TOKEN_MAXLEN = 5
EXPERIMENT_SRC_EXACT = {"localhost", "-", "", "8.8.8.8", "8.8.4.4",
                        "1.1.1.1", "9.9.9.9"}

# NOTE: "cyberlab" is deliberately NOT a prefix. The CyberLab Cowrie capture is
# imported as real sensor traffic (instance="CyberLab", src_ip = the dataset's
# hashed attacker id), so filtering on that string would hide the only genuine
# attacker data there is.


@functools.lru_cache(maxsize=1)
def _show_private() -> bool:
    # Lazy and failure-proof: storage must stay importable with no config.
    try:
        from core.config_loader import load_config
        return bool(load_config().dashboard.show_private_sources)
    except Exception:
        return False


def _is_non_routable(value) -> bool:
    if _show_private():
        return False
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return False        # a hashed identifier is not an IP; keep it
    return not addr.is_global


@functools.lru_cache(maxsize=8192)
def is_experiment_ip(ip: str) -> bool:
    """The whole harness test, keyed on src_ip alone.

    Memoised because addresses repeat enormously: a sensor switch ran this
    78,208 times over 766 distinct IPs, and re-parsing each was 0.49s of pure
    repeat work.
    """
    if ip.startswith(EXPERIMENT_SRC_PREFIXES):
        return True
    if ip.lower() in EXPERIMENT_SRC_EXACT:
        return True
    if len(ip) <= HARNESS_TOKEN_MAXLEN and "." not in ip:
        return True
    return _is_non_routable(ip)


def is_experiment_row(row) -> bool:
    """One row. THE definition -- every caller uses this one, so two endpoints
    can never disagree about what real traffic is."""
    return is_experiment_ip(str(row.get("src_ip") or ""))


def real_rows(rows):
    """Drop harness traffic. What every read path should go through."""
    return [r for r in rows if not is_experiment_row(r)]

"""
core/geoip.py — IP address -> country and city, from the offline DB-IP database.

One owner for the lookup: the dashboard map (hydrasentinel/geo.py), the REST API
and the canary alert all ask here, so they cannot disagree. No network call is
made at lookup time; hydrasentinel/geoip_fetch.py downloads the database once.
"""
import os

# data/ is runtime state (a ~130 MB file fetched once, gitignored), not code.
MMDB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "geoip.mmdb")

_geo_reader = None
_geo_reader_loaded = False
_geo_cache: dict = {}


def _load_geo_reader():
    global _geo_reader, _geo_reader_loaded
    if _geo_reader_loaded:
        return _geo_reader
    _geo_reader_loaded = True
    if not os.path.exists(MMDB_PATH):
        return None
    try:
        import geoip2.database
        _geo_reader = geoip2.database.Reader(MMDB_PATH)
    except Exception as e:
        print(f"[geo] failed: {e}")
        _geo_reader = None
    return _geo_reader


def geolocate(ip: str):
    """{"lat", "lon", "country", "city"} for a public address; None for private, loopback or unknown."""
    if not ip or ip in ("?", "127.0.0.1", "::1", ""):
        return None
    if ip in _geo_cache:
        return _geo_cache[ip]
    reader = _load_geo_reader()
    if reader is None:
        return None
    try:
        r = reader.city(ip)
        if r.location.latitude is None:
            _geo_cache[ip] = None
            return None
        result = {"lat": r.location.latitude, "lon": r.location.longitude,
                  "country": r.country.name or "Unknown", "city": r.city.name or ""}
        _geo_cache[ip] = result
        return result
    except Exception:
        _geo_cache[ip] = None
        return None

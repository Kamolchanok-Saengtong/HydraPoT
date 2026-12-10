"""
hydrasentinel/geo.py — GeoIP lookups + the sidebar's GeoIP status badge.
"""
import os

from dash import html, Input, Output

from hydrasentinel.server import app

# The lookup lives in core/geoip.py (shared with the REST API and the canary alert);
# geoip_fetch owns downloading the database. Names re-exported so callers are unchanged.
from core.geoip import MMDB_PATH, geolocate, _load_geo_reader   # noqa: F401


# ── GeoIP status badge ──────────────────────────────────────────────────────────

@app.callback(Output("geo-status", "children"), Input("page-store", "data"))
def update_geo_status(_page):
    if os.path.exists(MMDB_PATH):
        return html.Div("🌍 GeoIP ready", className="status-pill status-ok")
    return html.Div("⚠️ geoip.mmdb not found", className="status-pill status-warn")

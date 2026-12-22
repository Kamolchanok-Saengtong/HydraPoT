"""
hydrasentinel/ — HydraPoT's dashboard.

The interface is hydrasentinel/web (Next.js, served as static files by
api/api_server.py). The Python modules here are what it stands on: operator
login (auth.py, login_page.py), cached data access (data.py), and the
investigation, IOC and cost helpers the API services use.
"""

"""Shared test setup: no test may touch the production database."""
import pytest


@pytest.fixture(autouse=True)
def _no_production_db(monkeypatch):
    from core import storage
    monkeypatch.setattr(storage, "insert_command", lambda *a, **k: None)
    monkeypatch.setattr(storage, "insert_impactful", lambda *a, **k: None)

"""Shared test setup: no test may touch the production database, or read the
developer's own config."""
import os

import pytest

# Set at import, before any test module imports core.router (which reads the config
# once). Without it the tests read whatever config this checkout has: they passed
# with one operator's config.yaml and failed on a clean clone with only the template.
os.environ["HYDRAPOT_CONFIG"] = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                             "shell", "fixtures", "config.yaml")


@pytest.fixture(autouse=True)
def _no_production_db(monkeypatch, tmp_path):
    """Every storage call that would open data/logs/hydrapot.db opens a throwaway copy.

    Redirected at connect(), which every reader and writer in core/storage/ goes
    through, so a write path nobody thought to stub still cannot reach real data.
    """
    from core import storage
    real_connect, real_readonly = storage.connect, storage.connect_readonly
    test_db = str(tmp_path / "test.db")

    def _redirect(path):
        return test_db if path == storage.DB_PATH else path

    monkeypatch.setattr(storage, "connect", lambda path=storage.DB_PATH, *a, **k:
                        real_connect(_redirect(path), *a, **k))
    monkeypatch.setattr(storage, "connect_readonly", lambda path=storage.DB_PATH, *a, **k:
                        real_readonly(_redirect(path), *a, **k))

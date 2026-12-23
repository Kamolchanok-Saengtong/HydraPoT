"""storage.connect() must release its file handles when its with-block ends.

A million-row load test leaked one connection per write (5,114 of them) on
Python 3.14, where an unclosed sqlite3 connection waits for the cyclic garbage
collector, until the dashboard could not accept a socket.
"""
import gc
import os


def _open_fds():
    return len(os.listdir("/dev/fd"))


def test_with_connect_closes(tmp_path):
    from core import storage
    path = str(tmp_path / "t.db")
    storage.init_db(path)
    gc.disable()                   # prove it is the with-block, not the collector, that closes
    try:
        before = _open_fds()
        for i in range(200):
            storage.insert_command({"session_id": "s", "cmd": f"c{i}", "src_ip": "45.33.32.156"}, path=path)
            storage.query_after(0, 10, path=path)
        assert _open_fds() - before <= 2
    finally:
        gc.enable()

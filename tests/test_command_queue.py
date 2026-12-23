"""Queued command writes: every row lands, numbered in order per session, under concurrency."""
import sqlite3
import threading


def test_queued_rows_are_all_written_in_order(tmp_path):
    from core import storage
    path = str(tmp_path / "q.db")
    storage.init_db(path)
    storage.insert_command({"session_id": "s0", "cmd": "before", "src_ip": "45.33.32.156"}, path=path)

    def attacker(n):
        for i in range(200):
            storage.queue_command({"session_id": f"s{n}", "cmd": f"c{i}", "src_ip": "45.33.32.156"},
                                  path=path)

    threads = [threading.Thread(target=attacker, args=(n,)) for n in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert storage.flush_commands()

    db = sqlite3.connect(path)
    assert db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 2001
    for n in range(10):
        cmds = [c for c, in db.execute(
            "SELECT cmd FROM sessions WHERE session_id=? ORDER BY seq", (f"s{n}",))]
        # s0 already had a row written directly: the queue continues its numbering
        assert cmds == (["before"] if n == 0 else []) + [f"c{i}" for i in range(200)]

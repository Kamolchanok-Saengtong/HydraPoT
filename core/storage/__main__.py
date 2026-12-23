"""python -m core.storage [--migrate]: import the legacy JSON logs, then print row counts."""

import sys

from core.storage import (DB_PATH, migrate_auth_from_json, migrate_from_json,
                          migrate_impactful_from_json, stats)

if "--migrate" in sys.argv:
    s = migrate_from_json()
    print(f"[storage] files read     : {s['files']}")
    print(f"[storage] rows seen      : {s['rows_seen']}")
    print(f"[storage] rows inserted  : {s['rows_inserted']}  (dupes skipped)")
    if s["unreadable"]:
        print(f"[storage] unreadable     : {s['unreadable']}")
    a = migrate_auth_from_json()
    print(f"[storage] auth files     : {a['files']}")
    print(f"[storage] auth inserted  : {a['rows_inserted']} of {a['rows_seen']} seen")
    m = migrate_impactful_from_json()
    print(f"[storage] impactful files: {m['files']} ({m['empty']} empty)")
    print(f"[storage] impactful rows : {m['rows_inserted']} of {m['rows_seen']} seen")
st = stats()
print(f"[storage] db: {DB_PATH}")
print(f"[storage] {st['rows']:,} rows across {st['sessions']:,} sessions")
for k, v in st["per_instance"].items():
    print(f"    {k:<20} {v:>8,}")

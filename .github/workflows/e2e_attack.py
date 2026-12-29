"""Log in to a running honeypot over SSH and check a few answers.

Used by the first-run CI job: Cowrie only, no model, so every answer below
is one a clone must give with nothing but Docker and Python installed.
"""
import re
import sys
import time

import paramiko

port = int(sys.argv[1])
c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect("127.0.0.1", port=port, username="root", password="admin",
          look_for_keys=False, allow_agent=False, timeout=30)
ch = c.invoke_shell(term="xterm", width=120, height=40)
time.sleep(4)
ch.recv(65536)


def run(cmd):
    ch.send(cmd + "\n")
    time.sleep(4)
    out = ch.recv(65536).decode(errors="replace")
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out).replace("\r", "")


checks = {
    "cd /tmp && pwd": "/tmp",
    "uname -s": "Linux",
    "systemctl stop apache2": "Unit apache2.service not loaded",   # a unit no shipped host has
    "echo hello > a.txt; cat a.txt": "hello",
}
failed = False
for cmd, want in checks.items():
    out = run(cmd)
    ok = want in out
    failed |= not ok
    print(("ok   " if ok else "FAIL ") + cmd + "\n     " + out.strip().replace("\n", "\n     "))
c.close()
sys.exit(1 if failed else 0)

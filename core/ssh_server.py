"""
core/ssh_server.py — asyncssh server for HydraPot.

The handler we receive from main.py has signature:
    handle(cmd, write_fn, read_fn) -> (response, new_prompt)
"""

import asyncio
import concurrent.futures
import signal
import threading
import os
import queue
import json
import asyncssh
import shlex

from core import fullscreen
from datetime import datetime

from core.config_loader import load_config
from core import storage

HOST_KEY_PATH = "data/hostkey_asyncssh.key"
_cfg = load_config()
AUTH_LOG_PATH = _cfg.logging.auth_log
INSTANCE_NAME = _cfg.honeypot.instance_name

async def _read_hidden(process, prompt_text: str) -> str:
    """Read a password: nothing is echoed, and the Enter the user typed is answered with a newline."""
    chan = process.channel
    process.stdout.write(prompt_text)
    try:
        chan.set_echo(False)
    except Exception:
        pass
    try:
        line = await asyncio.wait_for(process.stdin.readline(), timeout=30.0)
        process.stdout.write("\r\n")
        return line.rstrip("\r\n")
    except asyncio.TimeoutError:
        return ""
    finally:
        try:
            chan.set_echo(True)
        except Exception:
            pass


def _parse_su(cmd: str):
    """(target user, login shell?, via sudo?) for the commands that switch user, else None."""
    try:
        a = shlex.split(cmd)
    except ValueError:
        return None
    sudo = a[:1] == ["sudo"]
    if sudo:
        a = a[1:]
    shells = ([], ["-i"], ["-s"], ["bash"], ["sh"], ["/bin/bash"], ["/bin/sh"], ["-i", "bash"])
    if a[:1] == ["su"]:
        login, user = False, "root"
        for x in a[1:]:
            if x in ("-", "-l", "--login", "-i"):
                login = True
            elif not x.startswith("-"):
                user = x
            else:
                return None
        return user, login, sudo
    if sudo and a in (["-i"], ["-s"]):
        return "root", a == ["-i"], True
    if sudo and len(a) >= 2 and a[0] == "-u" and a[2:] in shells:
        return a[1], "-i" in a[2:], True
    return None


def _append_json(path, entry):
    """Record one auth event. `path` is kept in the signature for the callers
    but is no longer written to — auth attempts live in SQLite now.

    This used to read the entire auth_log.json, append one entry, and write the
    whole array back. Unlike the session logs that file is shared by every
    session and never rolls over, so the cost of recording a login attempt grew
    with every login attempt ever recorded — worst possible shape for the one
    file an internet-facing honeypot appends to most."""
    try:
        storage.insert_auth(entry)
    except Exception as e:
        print(f"[storage] auth insert failed: {e}")


def get_host_key():
    os.makedirs(os.path.dirname(HOST_KEY_PATH) or ".", exist_ok=True)
    if os.path.exists(HOST_KEY_PATH):
        return asyncssh.read_private_key(HOST_KEY_PATH)
    key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
    key.write_private_key(HOST_KEY_PATH)
    print(f"[ssh_server] Generated new host key → {HOST_KEY_PATH}")
    return key


# Live session counter. Model calls are serialised (ondevice_agent._MODEL_LOCK
# — concurrent access aborts the process), so every extra session lengthens the
# queue everyone else waits in. Unbounded, a flood makes the honeypot answer
# nobody: still "up", still logging connections, useless. Refusing past a cap
# reads as a busy server, which is ordinary; hanging forever does not.
MAX_SESSIONS = 0        # set from config in start_server(); 0 = unlimited
_active_sessions = 0
_sessions_lock = threading.Lock()
# Per source address: one bot opening MAX_SESSIONS connections would otherwise
# hold every slot, and the sensor would stop seeing anyone else.
MAX_PER_SOURCE = 0      # 0 = unlimited
_per_source = {}        # ip -> open connections (operator accounting, not attacker-visible)


def _session_slots() -> tuple:
    with _sessions_lock:
        return _active_sessions, MAX_SESSIONS


class HoneypotServer(asyncssh.SSHServer):
    """Records every auth attempt and remembers the username for the session."""

    def __init__(self):
        self._peer    = ("?", 0)
        self.username = None
        self._counted = False
        self._source  = None      # the ip counted in _per_source

    def connection_made(self, conn):
        global _active_sessions
        self._peer = conn.get_extra_info("peername") or ("?", 0)
        ip, port = self._peer

        # Refuse over the cap BEFORE auth, so a flood costs us a TCP accept
        # and nothing else — no shell, no model queue slot. The attempt is
        # still logged: knowing you were flooded is the point.
        if MAX_PER_SOURCE:
            with _sessions_lock:
                mine = _per_source.get(ip, 0)
                if mine < MAX_PER_SOURCE:
                    _per_source[ip] = mine + 1
                    self._source = ip
            if self._source is None:
                print(f"[ssh_server] REFUSED {ip}:{port} — {MAX_PER_SOURCE} connections "
                      f"from this address already")
                _append_json(AUTH_LOG_PATH, {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": ip, "src_port": port,
                    "event": "refused_per_source", "username": None,
                    "password": None, "auth_type": "tcp_connect",
                    "instance": INSTANCE_NAME,
                })
                conn.abort()
                return
        if MAX_SESSIONS:
            with _sessions_lock:
                over = _active_sessions >= MAX_SESSIONS
                if not over:
                    _active_sessions += 1
                    self._counted = True
            if over:
                print(f"[ssh_server] REFUSED {ip}:{port} — at capacity "
                      f"({MAX_SESSIONS} sessions)")
                self._release_source()
                _append_json(AUTH_LOG_PATH, {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": ip, "src_port": port,
                    "event": "refused_capacity", "username": None,
                    "password": None, "auth_type": "tcp_connect",
                    "instance": INSTANCE_NAME,
                })
                conn.abort()
                return
        else:
            with _sessions_lock:
                _active_sessions += 1
                self._counted = True
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[ssh_server] Connection from {ip}:{port}")
        _append_json(AUTH_LOG_PATH, {
            "timestamp": ts,
            "src_ip":    ip,
            "src_port":  port,
            "event":     "connection",
            "username":  None,
            "password":  None,
            "auth_type": "tcp_connect",
            "instance":  INSTANCE_NAME,
        })

    def connection_lost(self, exc):
        global _active_sessions
        # Release the slot exactly once, whatever the reason for the drop —
        # a leak here would silently shrink capacity until nobody gets in.
        if self._counted:
            self._counted = False
            with _sessions_lock:
                _active_sessions = max(0, _active_sessions - 1)
        self._release_source()
        if exc:
            print(f"[ssh_server] Connection lost: {exc}")

    def _release_source(self):
        """Give back this address's slot, exactly once."""
        ip, self._source = self._source, None
        if ip is not None:
            with _sessions_lock:
                left = _per_source.get(ip, 0) - 1
                if left > 0:
                    _per_source[ip] = left
                else:
                    _per_source.pop(ip, None)

    def begin_auth(self, username):           return True
    def password_auth_supported(self):        return True
    def public_key_auth_supported(self):      return True

    def validate_password(self, username, password):
        ip, port = self._peer
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[ssh_server] [{ts}] {ip}:{port} login attempt → {username}:{password}")
        _append_json(AUTH_LOG_PATH, {
            "timestamp": ts,
            "src_ip":    ip,
            "src_port":  port,
            "username":  username,
            "password":  password,
            "auth_type": "password",
            "instance":  INSTANCE_NAME,
        })
        self.username = username
        return True

    def validate_public_key(self, username, key):
        ip, port = self._peer
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            fp = key.get_fingerprint()
        except Exception:
            fp = "(unknown)"
        print(f"[ssh_server] [{ts}] {ip}:{port} pubkey attempt → {username} ({fp})")
        _append_json(AUTH_LOG_PATH, {
            "timestamp": ts,
            "src_ip":    ip,
            "src_port":  port,
            "username":  username,
            "password":  fp,
            "auth_type": "publickey",
            "instance":  INSTANCE_NAME,
        })
        self.username = username
        return True


async def _shell_session(process, handler_factory, hostname, os_banner):
    peer     = process.get_extra_info("peername")
    src_ip   = peer[0] if peer else "?"
    src_port = peer[1] if peer else 0
    peer_str = f"{src_ip}:{src_port}"

    # asyncssh has no "server" extra_info key, so the old lookup always
    # returned None and every session silently fell back to root — logging in
    # as `admin` still gave `root@psu:~#`. Ask asyncssh directly, then the
    # connection owner (our HoneypotServer, which records username in
    # validate_password), then give up.
    conn     = process.get_extra_info("connection")
    username = process.get_extra_info("username")
    if not username and conn is not None:
        username = conn.get_extra_info("username")
        if not username:
            owner = conn.get_owner() if hasattr(conn, "get_owner") else None
            username = getattr(owner, "username", None)
    username = username or "root"

    prompt_char = "#" if username == "root" else "$"
    # Home follows the account, like a real box. Was hardcoded "/root", so
    # logging in as `admin` showed `admin@psu:~$` while `pwd` returned /root —
    # a giveaway an attacker checks in the first few commands.
    home        = "/root" if username == "root" else f"/home/{username}"
    cwd         = home

    # ── resolve public IP for geo mapping ─────────────────────────
    import ipaddress
    try:
        is_private = ipaddress.ip_address(src_ip).is_private
    except ValueError:
        is_private = True

    if is_private:
        # testing locally — can't geolocate private IPs
        public_ip = src_ip
    else:
        # real attacker from internet — their IP is already public
        public_ip = src_ip

    def make_prompt():
        display = "~" if cwd == home else cwd
        return f"{username}@{hostname}:{display}{prompt_char} "

    prompt = make_prompt()
    swallow = {"lines": 0}
    identity_stack = []                # who we were before each `su` / `sudo -u`
    # handler_factory() connects to the Cowrie backend (main.py's
    # _make_cowrie()), a blocking socket call now bounded by
    # CowrieAgent.CONNECT_TIMEOUT but still slow. asyncssh runs every session
    # on one event loop, so calling this inline used to freeze every other
    # connected attacker's I/O for the duration — off-loaded the same way
    # per-command dispatch already is below.
    sock = process.get_extra_info("sockname")
    term = process.get_terminal_type() if hasattr(process, "get_terminal_type") else None
    conn_info = {"port": src_port,
                 "local_ip": str(sock[0]).removeprefix("::ffff:") if sock else None,
                 "term": term,
                 "cols": (process.get_terminal_size() or (80,))[0] if term else None}
    command_handler = await asyncio.to_thread(
        handler_factory, src_ip=src_ip, public_ip=public_ip, username=username,
        conn=conn_info)

    try:
        if process.command is None:
            banner = getattr(command_handler, "motd", None)
            process.stdout.write((banner() if banner else f"Welcome to {os_banner}\n\n").replace("\n", "\r\n"))
            process.stdout.write(prompt)
    except (BrokenPipeError, asyncssh.ConnectionLost):
        print(f"[ssh_server] {peer_str} disconnected before shell opened")
        process.exit(0)
        return

    loop = asyncio.get_running_loop()
    def write_fn(text: str):
        try:
            loop.call_soon_threadsafe(process.stdout.write, text)
        except Exception as e:
            print(f"[ssh_server] write_fn error from {src_ip}: {e!r}")

    # Tab, as bash does: complete from this session's own filesystem; a second Tab on an
    # ambiguous word lists the choices. Nothing is typed to the shell, so it is never logged.
    last_tab = {"line": None}
    def _on_tab(line, pos):
        rule = getattr(command_handler, "rulecore", None)
        if rule is None or process.command is not None:
            return False
        try:
            start, names = rule.completions(line, pos)
        except Exception:
            return False
        if not names:
            return False
        common = os.path.commonprefix(names)
        typed = line[start:pos]
        if len(names) == 1 or len(common) > len(typed):
            tail = common + (" " if len(names) == 1 and not common.endswith("/") else "")
            last_tab["line"] = None
            return line[:start] + tail + line[pos:], start + len(tail)
        if last_tab["line"] != line:
            last_tab["line"] = line
            return False
        last_tab["line"] = None
        editor = getattr(process.channel, "_editor", None)
        if editor is None:
            return False
        cols = max(1, (process.get_terminal_size() or (80,))[0])
        names = [n.rstrip("/").rsplit("/", 1)[-1] + ("/" if n.endswith("/") else "") for n in names]
        width = max(len(n) for n in names) + 2
        per_row = max(1, cols // width)
        rows = [names[i:i + per_row] for i in range(0, len(names), per_row)]
        listing = "\r\n".join("".join(n.ljust(width) for n in r).rstrip() for r in rows)
        editor._erase_input()
        editor._output("\r\n" + listing + "\r\n" + prompt)
        editor._start_column = editor._cursor
        return line, pos
    try:
        process.channel.register_key("\t", _on_tab)
    except Exception as e:
        print(f"[ssh_server] tab completion unavailable: {e!r}")

    keystroke_q: queue.Queue = queue.Queue()
    def read_fn():
        try:
            return keystroke_q.get_nowait()
        except queue.Empty:
            return None

    # `ssh host cmd`: run it once through the same handler, no banner or prompt,
    # then close. Without this the session waited for typed input and hung.
    if process.command is not None:
        cmd = process.command.strip()
        print(f"\033[36m[{datetime.now().strftime('%H:%M:%S')}] {peer_str} ➜\033[0m {cmd}")
        try:
            response, _ = await asyncio.to_thread(command_handler, cmd, write_fn, read_fn)
        except Exception as e:
            print(f"[ssh_server] Handler error on '{cmd}' from {peer_str}: {e!r}")
            response = ""      # never show the attacker a Python error
        if isinstance(response, str) and response and not response.startswith("__SWALLOW_"):
            process.stdout.write(response.replace("\r\n", "\n") + "\n")
        print(f"[ssh_server] {peer_str} exec session ending")
        process.exit(0)
        return

    try:
        while True:
            try:
                async for line in process.stdin:
                    cmd = line.rstrip("\r\n").strip()

                    ts = datetime.now().strftime("%H:%M:%S")
                    if cmd:
                        print(f"\033[36m[{ts}] {peer_str} ➜\033[0m {cmd}")

                    if not cmd:
                        process.stdout.write(prompt)
                        continue

                    if swallow["lines"] > 0:
                        swallow["lines"] -= 1
                        process.stdout.write(prompt)
                        continue

                    if cmd in ("exit", "logout") and identity_stack:
                        prev = identity_stack.pop()
                        command_handler.switch_user(prev["username"], False)
                        username, home, prompt_char, cwd = (prev["username"], prev["home"],
                                                            prev["char"], prev["cwd"])
                        prompt = make_prompt()
                        process.stdout.write("exit\r\n" + prompt)
                        continue

                    if cmd in ("exit", "logout", "quit"):
                        process.stdout.write("logout\r\n")
                        print(f"[ssh_server] {peer_str} clean exit via '{cmd}'")
                        raise SystemExit

                    is_cd = False
                    if cmd == "clear":
                        process.stdout.write("\x1b[H\x1b[2J\x1b[3J" + prompt)
                        continue

                    # ── cd: tracked locally AND forwarded ────────────────
                    # Local tracking keeps the prompt instant. Forwarding is
                    # what was missing: this block used to `continue`, so the
                    # agent never saw `cd` and SYSTEM_STATE["cwd"] stayed at
                    # its initial value forever — the prompt said /home while
                    # `pwd` and `ls` still answered from /root.
                    is_cd = cmd == "cd" or cmd.startswith("cd ")
                    if is_cd:
                        parts = cmd.split(None, 1)
                        # bare `cd` and `cd ~` go to THIS account's home, not
                        # always /root — same reason as the prompt above
                        target = parts[1].strip() if len(parts) > 1 else home

                        if target == "~":
                            target = home
                        elif target.startswith("~/"):
                            target = home.rstrip("/") + target[1:]
                        elif target == "-":
                            target = cwd          # simplification
                        elif not target.startswith("/"):
                            target = cwd.rstrip("/") + "/" + target

                        # resolve . and ..
                        segments = []
                        for p in target.split("/"):
                            if p == "..":
                                if segments:
                                    segments.pop()
                            elif p and p != ".":
                                segments.append(p)
                        cwd = "/" + "/".join(segments)
                        if not cwd:
                            cwd = "/"

                        prompt = make_prompt()
                        # no `continue` — fall through to the agent so it can
                        # update its own cwd and report a real cd error
                    switch = _parse_su(cmd) if hasattr(command_handler, "switch_user") else None
                    if switch:
                        target, login, via_sudo = switch
                        info = command_handler.user_info(target)
                        if via_sudo and username != "root" and not command_handler.is_sudoer(username):
                            await _read_hidden(process, f"[sudo] password for {username}: ")
                            process.stdout.write(f"{username} is not in the sudoers file.  "
                                                 f"This incident will be reported.\r\n" + prompt)
                            continue
                        if info is not None and username != "root":      # root needs no password
                            who = f"[sudo] password for {username}: " if via_sudo else "Password: "
                            if not await _read_hidden(process, who):
                                process.stdout.write(("sudo: no password was provided\r\nsudo: 1 incorrect "
                                                      "password attempt" if via_sudo else "su: Authentication failure")
                                                     + "\r\n" + prompt)
                                continue
                        problem = command_handler.switch_user(target, login)
                        if problem:
                            process.stdout.write(problem + "\r\n" + prompt)
                            continue
                        identity_stack.append({"username": username, "home": home,
                                               "char": prompt_char, "cwd": cwd})
                        username, home = target, info["home"]
                        prompt_char = "#" if target == "root" else "$"
                        if login:
                            cwd = home
                        prompt = make_prompt()
                        process.stdout.write(prompt)
                        continue
                    actual = cmd.strip()[5:].strip() if cmd.strip().startswith("sudo ") else cmd.strip()
                    if actual.split()[0] == "passwd":
                        try:
                            pw1 = await asyncio.wait_for(
                                _read_hidden(process, "New password: "), timeout=30.0
                            )
                            pw2 = await asyncio.wait_for(
                                _read_hidden(process, "Retype new password: "), timeout=30.0
                            )
                            process.stdout.write("passwd: password updated successfully\r\n")
                        except asyncio.TimeoutError:
                            process.stdout.write("\r\npasswd: Authentication token manipulation error\r\n")
                        process.stdout.write(prompt)
                        continue

                    # ── full-screen programs (top, watch) keep the terminal ──
                    if process.get_terminal_type():
                        spec = (getattr(command_handler, "screen", lambda c: None)(cmd)
                                or fullscreen.watch_spec(cmd, command_handler, hostname)
                                or fullscreen.pager_spec(cmd, command_handler)
                                or fullscreen.stream_spec(cmd, command_handler,
                                                          {"hostname": hostname,
                                                           "local_ip": conn_info.get("local_ip")}))
                        if spec:
                            try:
                                await fullscreen.run(process, spec)
                            except asyncssh.ConnectionLost:
                                raise
                            except Exception as e:
                                print(f"[ssh_server] full-screen error on '{cmd}': {e!r}")
                            if not process.stdout.is_closing():
                                process.stdout.write(prompt)
                            continue

                    # ── everything else goes to the agent ──
                    try:
                        response, new_prompt = await asyncio.to_thread(
                            command_handler, cmd, write_fn, read_fn
                        )
                    except Exception:
                        import traceback
                        print(f"[ssh_server] Handler error on '{cmd}' from {peer_str}:")
                        traceback.print_exc()
                        # Silence, as for a command that prints nothing. The exception
                        # text ("expected string ... got 'dict'") told the attacker
                        # this was not bash; the traceback above is for the operator.
                        response, new_prompt = ("", "")

                    # only accept new_prompt from agent if it contains path info
                    # otherwise we keep our locally tracked prompt. For `cd` the
                    # local prompt already reflects the move and carries the
                    # real username, so it stays authoritative.
                    if new_prompt and not is_cd:
                        prompt = new_prompt if new_prompt.endswith(" ") else new_prompt + " "
                    # the shell engine knows where `cd` really landed, including
                    # `cd x && ...` and a cd that failed; the parse above cannot
                    reg = getattr(command_handler, "register", None)
                    if reg is not None and reg.cwd():
                        cwd = reg.cwd()
                        prompt = make_prompt()
                        
                    if isinstance(response, str) and response.startswith("__SWALLOW_"):
                        try:
                            swallow["lines"] = int(response.split("_")[-1])
                        except ValueError:
                            swallow["lines"] = 2
                        response = ""

                    if response:
                        response = response.replace("\r\n", "\n").replace("\n", "\r\n")
                        try:
                            process.stdout.write(response + "\r\n")
                        except Exception as e:
                            print(f"[ssh_server] stdout.write error from {peer_str}: {e!r}")

                    try:
                        process.stdout.write(prompt)
                    except Exception as e:
                        print(f"[ssh_server] prompt write error from {peer_str}: {e!r}")

                print(f"[ssh_server] {peer_str} stdin closed (client disconnected)")
                break

            except asyncssh.TerminalSizeChanged:
                continue

            except asyncssh.BreakReceived:
                # bash discards a half-typed line on Ctrl-C. The editor redraws what it still
                # holds after any write, so empty it before the prompt goes out.
                editor = getattr(process.channel, "_editor", None)
                if editor is not None:
                    editor._line, editor._pos, editor._left_pos, editor._right_pos = "", 0, 0, 0
                process.stdout.write("^C\r\n" + prompt)
                if editor is not None:
                    editor._reset_line()
                continue

    except (SystemExit, asyncssh.ConnectionLost, ConnectionError):
        pass                          # the client went away (reset, broken pipe): normal for scanners
    except Exception as e:
        import traceback
        print(f"[ssh_server] Session error from {peer_str}: {e!r}")
        traceback.print_exc()
    finally:
        print(f"[ssh_server] {peer_str} session ending")
        process.exit(0)


async def _run_server(handler_factory, host, port, hostname, os_banner,
                      ssh_version=None):
    host_key = get_host_key()

    async def process_factory(process):
        await _shell_session(process, handler_factory, hostname, os_banner)

    # server_version is the identity string in the SSH handshake, sent before
    # authentication -- the first thing a scanner reads. Unset, asyncssh sends
    # "AsyncSSH_<version>" and nmap reports `AsyncSSH sshd`, which no real host
    # would run. Passed as bytes-safe printable ASCII; asyncssh prepends
    # "SSH-2.0-" itself, so this is just the software part.
    kwargs = {"server_version": ssh_version} if ssh_version else {}

    global _listener
    _listener = await asyncssh.create_server(
        HoneypotServer, host, port,
        server_host_keys=[host_key],
        process_factory=process_factory,
        encoding="utf-8",
        line_editor=True,
        line_echo=True,
        **kwargs,
    )
    print(f"[HydraPot] SSH server listening on {host}:{port}")
    print(f"[HydraPot] Test with: ssh {_cfg.agents.cowrie.username}@{host} -p {port}")


_listener = None     # the listening socket, kept so shutdown can close it at once


def _release_ports():
    """Close the listening sockets NOW, not when the interpreter finally exits.

    Interpreter teardown (unloading the local model, CUDA) can take many seconds, and
    until it ends the port stays taken: a quick restart failed with "already in use".
    """
    if _listener is not None:
        _listener.close()
    try:
        from core import canary
        canary.stop()
    except Exception:
        pass


def start_server(handler_factory, host="127.0.0.1", port=2223,
                 hostname="svr04", os_banner="Ubuntu 12.04 LTS",
                 max_sessions=0, ssh_version=None, max_per_source=0):
    global MAX_SESSIONS, MAX_PER_SOURCE
    MAX_SESSIONS = int(max_sessions or 0)
    MAX_PER_SOURCE = int(max_per_source or 0)
    if MAX_SESSIONS:
        print(f"[ssh_server] session cap: {MAX_SESSIONS} concurrent")
    if MAX_PER_SOURCE:
        print(f"[ssh_server] per-address cap: {MAX_PER_SOURCE} concurrent")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    # Every session's setup and commands run in to_thread, and nearly all of
    # that time is spent sleeping on Cowrie's reply. The default pool is
    # min(32, CPUs + 4) threads: on 8 CPUs, 12 threads capped the whole
    # honeypot near 36 commands a second, and logins queued behind commands
    # until 100 concurrent attackers timed out. One thread per session it can
    # hold, since a waiting thread costs almost nothing.
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(
        max_workers=(MAX_SESSIONS + 8) if MAX_SESSIONS else 512, thread_name_prefix="hp-session"))

    # SIGTERM is what systemd and Docker send to stop a service; Ctrl-C sends
    # SIGINT. Only SIGINT became KeyboardInterrupt, so under a service manager
    # the process was killed outright and main()'s `finally` — which flushes
    # buffered SIEM events — never ran. Every restart silently dropped
    # whatever had not been exported yet.
    #
    # loop.stop() returns run_forever() normally, so the finally blocks here
    # and in main() both execute. add_signal_handler is Unix-only and raises
    # on some embedded loops, hence the guard.
    def _graceful(signame):
        print(f"\n[ssh_server] {signame} received — closing sessions and "
              f"flushing buffers...")
        _release_ports()
        loop.stop()

    for signame in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, signame, None)
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, _graceful, signame)
        except (NotImplementedError, RuntimeError):
            pass   # non-Unix or a loop that does not support it

    try:
        loop.run_until_complete(
            _run_server(handler_factory, host, port, hostname, os_banner,
                        ssh_version)
        )
        loop.run_forever()
    except (KeyboardInterrupt, SystemExit):
        print("\n[ssh_server] Shutdown requested...")
    finally:
        _release_ports()
        loop.close()
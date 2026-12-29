"""
main.py — HydraPoT's entry point. What is wired to what.

This file starts things and connects them. It deliberately holds no honeypot
behaviour: if you are looking for how a command is answered, it is not here.

    shell/session.py   one SSH session's command handler (and shell/ beneath it)
    ssh_server.py      the listener; calls the handler for every command
    agent_manager/     who answers: cowrie, on_device, cloud
    plugins/           FI rules, static handlers, SIEM exporters
    threat_intel/      correlation -> detection -> severity -> alerting
    core/storage/      SQLite

Run with `hp --run`, or `python main.py`.
"""
import os
import sys

# docker-compose.yml lives beside this file; compose is run from here so it
# finds both it and .env regardless of the caller's working directory.
_HERE = os.path.dirname(os.path.abspath(__file__))

from core.config_loader import load_config, export_cowrie_port, export_proxy_env, clean_env_file, CLOUD_API_KEY_ENV
from agent_manager.cowrie_agent import CowrieAgent
from agent_manager.ondevice_agent import OnDeviceAgent
from agent_manager.cloud_agent import CloudAgent
from plugins.plugin_loader import PluginManager
from shell import session as _session
from core.ssh_server import start_server
from threat_intel import sweeper
from core import storage


# Set by main(). Kept as module globals because the SSH server builds a handler
# per connection and needs them, and because `import main; main.config = ...` is
# how the tests stand a session up without booting the whole honeypot.
config   = None
ondevice = None
cloud    = None


def make_command_handler(cowrie, **kwargs):
    """One session's handler. The work is in shell/session.py.

    A thin wrapper so config and the two model agents -- which live here because
    main() builds them -- reach the session without shell/ importing main.
    """
    return _session.make_command_handler(
        cowrie, config=config, ondevice=ondevice, cloud=cloud, **kwargs)


# Re-exported because hp.py and the dashboard import these names from main.
ALERT_SWEEP_SEC = sweeper.SWEEP_INTERVAL_SEC


def _exit_no_cloud_key() -> None:
    """Explain the missing key and stop, instead of a traceback."""
    from cli.wizard.banner import sad_squid

    lines = [
        "",
        *[f"      {row}" for row in sad_squid().splitlines()],
        "",
        "  HydraPoT can't start: the cloud agent has no API key.",
        "",
        f"  Set one:      export {CLOUD_API_KEY_ENV}=sk-...   (in .env or your shell)",
        "  Or turn it off in config.yaml:",
        "                agents:",
        "                  cloud:",
        "                    enabled: false",
        "",
        "  The honeypot runs fine without it — Cowrie and the local model",
        "  answer everything, per routing.fi_routing.",
        "",
    ]
    try:
        from rich.console import Console
        Console().print("\n".join(lines), style="yellow", highlight=False)
    except ImportError:
        print("\n".join(lines))

    # os._exit, not sys.exit: the local model may already be loaded, and
    # llama_cpp's destructor runs after its own globals are gone, printing 15
    # lines of teardown traceback that bury the message above.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(1)


def _ssh_ready(host: str, port: int, timeout: float = 1.5) -> bool:
    """Does an SSH server answer there?

    A plain TCP connect is not enough: Docker publishes a port the moment the
    container is created, so it accepts and then closes while Cowrie inside is
    still booting. That made "Cowrie up" print ~15s before it was true, and the
    first session got EOF instead of a banner. SSH servers speak first, so the
    banner is the real signal.
    """
    import socket
    try:
        with socket.create_connection((host or "127.0.0.1", port), timeout) as s:
            s.settimeout(timeout)
            return s.recv(4).startswith(b"SSH-")
    except OSError:
        return False


def _compose_cmd() -> list | None:
    """['docker', 'compose'] or ['docker-compose'], whichever exists."""
    import shutil
    import subprocess
    if shutil.which("docker"):
        probe = subprocess.run(["docker", "compose", "version"],
                               capture_output=True, timeout=15)
        if probe.returncode == 0:
            return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    return None


def _recreate_cowrie(port: int) -> None:
    """Republish the container on the new port.

    `restart` is not enough: a port mapping is fixed when the container is
    CREATED, so only `up -d` picks up a change. Never fatal -- Cowrie being
    down degrades a session, it does not stop the honeypot.
    """
    import subprocess

    cmd = _compose_cmd()
    if cmd is None:
        print("[HydraPot] docker compose not found — start Cowrie yourself "
              f"once it publishes {port}")
        return

    print(f"[HydraPot] republishing Cowrie on {port}: {' '.join(cmd)} up -d cowrie")
    try:
        # cowrie only: a bare `up -d` also starts the containerised honeypot on
        # the port this process is about to bind
        # remove first: compose v1 crashes (KeyError 'ContainerConfig') recreating in place
        subprocess.run(cmd + ["rm", "-sf", "cowrie"], cwd=_HERE, capture_output=True, timeout=120)
        r = subprocess.run(cmd + ["up", "-d", "cowrie"], cwd=_HERE,
                           capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        print("[HydraPot] ⚠ compose timed out; start it yourself")
        return
    if r.returncode != 0:
        tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
        print("[HydraPot] ⚠ compose failed — Cowrie may be unreachable:")
        for line in tail:
            print(f"    {line}")
        print(f"    run it yourself: {' '.join(cmd)} up -d cowrie")
    else:
        import time
        for _ in range(40):                       # up to ~20s
            if _ssh_ready("127.0.0.1", port):
                print(f"[HydraPot] Cowrie up on 127.0.0.1:{port}")
                return
            time.sleep(0.5)
        print(f"[HydraPot] ⚠ compose started but nothing is listening on {port} yet")


def _machine_fingerprint() -> str:
    """What the fake machine is made of: the parts of the config that describe it, plus the
    files they point at. Changing anything else (routing, dashboard...) leaves it alone, so a
    returning attacker's files are not wiped by an unrelated edit."""
    import hashlib
    from core.config_loader import read_raw
    raw = read_raw()
    keep = {"hostname": (raw.get("honeypot") or {}).get("hostname"),
            "kernel": [(raw.get("honeypot") or {}).get(k) for k in ("kernel", "kernel_build", "arch")],
            "system_state": raw.get("system_state"), "filesystem": raw.get("filesystem")}
    h = hashlib.sha256(repr(sorted(keep.items(), key=lambda kv: kv[0])).encode())
    # the canary link is baked into a decoy file, so a new address must rebuild the machine
    from core import canary
    from core.config_loader import load_config
    _c = load_config().canary
    h.update((canary.link(_c) if _c.enabled else "").encode())
    from core.config_loader import machine_dir
    plugins = os.path.join(_HERE, "plugins")
    host = machine_dir()        # the host's own decoys and process list, if it has them
    for target in [os.path.join(plugins, b) for b in ("decoys", os.path.join("cowrie", "processes.json"), "snapshot")] \
            + ([host] if host else []):
        paths = [target] if os.path.isfile(target) else sorted(
            os.path.join(d, f) for d, _, fs in os.walk(target) for f in fs)
        for path in paths:
            with open(path, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def _rebuild_machine_if_changed() -> bool:
    """Rebuild the Cowrie filesystem when the machine in config.yaml changed. True if it did.

    So editing hardware, users, files or processes in config.yaml is all a user does: the
    next `hp --run` regenerates what Cowrie shows and restarts it.
    """
    import subprocess
    stamp = os.path.join(_HERE, "plugins", "cowrie", ".machine")
    try:
        now = _machine_fingerprint()
    except Exception as exc:                     # a broken config is reported where it is read
        print(f"[HydraPot] ⚠ could not check whether the machine changed: {exc}")
        return False
    try:
        with open(stamp) as fh:
            if fh.read().strip() == now and os.path.exists(os.path.join(_HERE, "plugins", "cowrie", "fs.pickle")):
                return False
    except OSError:
        pass
    print("[HydraPot] the machine in config.yaml changed — rebuilding what attackers see")
    r = subprocess.run([sys.executable, os.path.join(_HERE, "plugins", "cowrie_fs.py")],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        print("[HydraPot] ⚠ rebuild failed, keeping the previous machine:")
        for line in (r.stderr or r.stdout).strip().splitlines()[-4:]:
            print(f"    {line}")
        return False
    with open(stamp, "w") as fh:
        fh.write(now)
    return True


def _restart_cowrie() -> None:
    """Cowrie reads its filesystem at start. Remove then `up -d cowrie`: compose v1 cannot
    recreate a container in place, and `down` would take the other services with it."""
    import subprocess
    cmd = _compose_cmd()
    if cmd is None:
        print("[HydraPot] docker compose not found — restart Cowrie yourself to show the new machine")
        return
    try:
        subprocess.run(cmd + ["rm", "-sf", "cowrie"], cwd=_HERE, capture_output=True, timeout=120)
        subprocess.run(cmd + ["up", "-d", "cowrie"], cwd=_HERE, capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        print("[HydraPot] ⚠ compose timed out; restart Cowrie yourself")


def _exit_port_in_use(host: str, port: int) -> None:
    """Name the taken port and how to move, instead of a bind traceback."""
    from cli.wizard.banner import sad_squid

    finder = ("lsof -nP -iTCP:%d -sTCP:LISTEN" % port if sys.platform == "darwin"
              else "ss -ltnp | grep :%d" % port)
    lines = [
        "",
        *[f"      {row}" for row in sad_squid().splitlines()],
        "",
        f"  HydraPoT can't start: {host}:{port} is already in use.",
        "",
        "  Pick another port:",
        f"                hp --run --port {port + 1}",
        "  Or set it permanently in config.yaml:",
        "                honeypot:",
        f"                  port: {port + 1}",
        "",
        "  To see what is holding it:",
        f"                {finder}",
        "",
        "  A previous `hp --run` that did not exit cleanly is the usual cause.",
        "",
    ]
    try:
        from rich.console import Console
        Console().print("\n".join(lines), style="yellow", highlight=False)
    except ImportError:
        print("\n".join(lines))
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(1)


def _start_alert_sweeper(plugins=None):
    sweeper.start(config, plugins=plugins)


def _get_alert_manager():
    return sweeper.get_alert_manager()


def main(cfg=None):
    """cfg: the config `hp --run` already loaded, with its --host/--port applied.
    Loading it again here dropped those, so the Docker image's --host 0.0.0.0
    never took effect and the port was unreachable from outside the container."""
    global config, ondevice, cloud
    config = cfg or load_config()
    # No path argument: PluginManager anchors its own directories to the repo
    # root. Passing "plugins/" made loading depend on the cwd, so anything that
    # did not start HydraPoT from the repo root got zero FI rules and zero
    # static handlers, silently -- no error, just a honeypot missing plugins.
    plugins = PluginManager()
    plugins.load_all()

    ondevice = OnDeviceAgent(
        model        = config.agents.on_device.model,
        quantization = config.agents.on_device.quantization,
        gguf_file    = config.agents.on_device.gguf_file,
        temperature  = config.agents.on_device.temperature,
        max_tokens   = config.agents.on_device.max_tokens,
        do_sample    = config.agents.on_device.do_sample,
        mode         = getattr(config.agents.on_device, "mode", "local"),
        base_url     = getattr(config.agents.on_device, "base_url", None),
    ) if config.agents.on_device.enabled else None

    try:
        cloud = CloudAgent(
            provider    = config.agents.cloud.provider,
            model       = config.agents.cloud.model,
            base_url    = getattr(config.agents.cloud, "base_url", None),
            temperature = config.agents.cloud.temperature,
            max_tokens  = config.agents.cloud.max_tokens,
        ) if config.agents.cloud.enabled else None
    except EnvironmentError:
        # Shipped config enables cloud, so a first run with no key raised a
        # traceback before the honeypot ever started.
        _exit_no_cloud_key()

    if ondevice is not None:
        # Bounds how long a session waits for its turn at the serialised
        # model; see ondevice_agent._MODEL_LOCK.
        ondevice.wait_timeout = float(
            getattr(config.honeypot, "model_wait_timeout", 20.0) or 0)
    print(f"[HydraPot] on_device: {'loaded' if ondevice else 'DISABLED'}")
    print(f"[HydraPot] cloud: {'loaded' if cloud else 'DISABLED'}")

    # The Honey Router loads its encoder on first use (~10 s). Do it now, not inside
    # the first attacker's first command.
    if config.routing.mode == "smart_router":
        try:
            from honeyrouter import live as _router_live
        except ImportError as e:
            # core.router falls back to fi_routing the same way, per command
            print(f"[HydraPot] router: UNAVAILABLE, using fi_routing "
                  f"(no {e.name}: pip install -e '.[router]')")
        else:
            _router_live.pick("warmup")
            print("[HydraPot] router: Honey Router loaded" if not _router_live.last_error()
                  else f"[HydraPot] router: UNAVAILABLE, using fi_routing ({_router_live.last_error()})")

    # Keep docker-compose publishing the port config.yaml connects to, and make
    # sure something is actually listening there. Done on every run so hand-
    # editing config.yaml is enough -- the two cannot drift, and a stopped
    # container does not silently degrade every cowrie-routed command.
    if clean_env_file():
        print("[HydraPot] removed old port settings from .env (they come from config.yaml)")
    try:
        export_proxy_env(config.dashboard)
    except ValueError as e:
        print(f"[HydraPot] dashboard TLS not applied: {e}")
    if config.agents.cowrie.enabled:
        _port = config.agents.cowrie.port
        export_cowrie_port(_port)
        _rebuilt = _rebuild_machine_if_changed()
        if _rebuilt:
            _restart_cowrie()
        if _rebuilt or not _ssh_ready(config.agents.cowrie.host, _port):
            _recreate_cowrie(_port)

    # Optional startup prune. Off unless logging.retention_on_start is true —
    # nothing should silently delete capture data just because the process
    # restarted. Failures are reported and ignored: a retention problem must
    # never stop the honeypot from starting.
    if getattr(config.logging, "retention_on_start", False):
        try:
            res = storage.prune(
                retention_days=config.logging.retention_days,
                max_rows=config.logging.retention_max_rows,
                protect_instances=config.logging.retention_protect_instances,
                vacuum=config.logging.retention_vacuum,
                dry_run=False,
            )
            gone = sum(v["deleted"] for v in res.values() if isinstance(v, dict))
            if gone:
                print(f"[HydraPot] retention: pruned {gone:,} rows, "
                      f"{res['size_before']/1048576:.0f}MB -> "
                      f"{res['size_after']/1048576:.0f}MB")
        except Exception as e:
            print(f"[HydraPot] retention FAILED ({type(e).__name__}: {e}) — continuing")

    def _cowrie_login_failed(e):
        # Raised at the first command that needs Cowrie, inside a live session: say
        # why loudly, and never let it reach the attacker. CowrieAgent then reports
        # itself unavailable, so its commands fall back to a model.
        print("=" * 72)
        print(f"[HydraPot] ⚠  COWRIE BACKEND LOGIN FAILED as "
              f"'{config.agents.cowrie.username}:{config.agents.cowrie.password}'")
        print(f"[HydraPot] ⚠  {type(e).__name__}: {e}")
        print(f"[HydraPot] ⚠  Fix: make config.yaml agents.cowrie creds match "
              f"Cowrie's userdb (Cowrie's default is root/admin).")
        print(f"[HydraPot] ⚠  Session continues WITHOUT Cowrie — cowrie-routed "
              f"commands will be degraded, but the attacker is not disconnected.")
        print("=" * 72)

    def _make_cowrie():
        # Lazy: the login to Cowrie happens on the first command that needs it, so a
        # session answered from state alone never holds a Cowrie connection.
        c = CowrieAgent(
            host     = config.agents.cowrie.host,
            port     = config.agents.cowrie.port,
            username = config.agents.cowrie.username,
            password = config.agents.cowrie.password,
            lazy     = True,
            on_connect_error = _cowrie_login_failed,
        )
        # Disabled in config.yaml means unused: no login, no per-session warning
        # banner. `available` stays False, so every Cowrie call degrades to a model.
        if not config.agents.cowrie.enabled:
            c.available = False
            c.lazy = False
        return c

    # Headless analysis loop. Started only when at least one notification
    # channel is configured, so a sensor nobody is watching does not burn CPU
    # correlating for an audience that does not exist.
    _am = _get_alert_manager()
    if _am and _am._enabled_channels():
        _start_alert_sweeper(plugins)
        print(f"[HydraPot] alert sweep every {ALERT_SWEEP_SEC}s -> "
              f"{', '.join(_am._enabled_channels())}")

    if config.canary.enabled:
        from core import canary
        if canary.start(config.canary, _get_alert_manager()):
            print(f"[HydraPot] canary listening on :{config.canary.port}  bait link {canary.link(config.canary)}")

    try:
        start_server(
            handler_factory = lambda src_ip="?", public_ip="?", username="root", conn=None: make_command_handler(
                _make_cowrie(), src_ip=src_ip, public_ip=public_ip,
                plugins=plugins, username=username, conn=conn
            ),
            host            = config.honeypot.host,
            port            = config.honeypot.port,
            hostname        = config.honeypot.hostname,
            os_banner       = config.honeypot.os,
            max_sessions    = getattr(config.honeypot, "max_sessions", 0),
            max_per_source  = getattr(config.honeypot, "max_sessions_per_source", 0),
            ssh_version     = getattr(config.honeypot, "ssh_version", None),
        )
    except KeyboardInterrupt:
        print("\n[HydraPot] Shutting down...")
    except OSError as e:
        # EADDRINUSE is 48 on macOS/BSD, 98 on Linux
        if e.errno not in (48, 98):
            raise
        _exit_port_in_use(config.honeypot.host, config.honeypot.port)
    finally:
        plugins.flush_exporters()
        storage.flush_commands()   # queued rows: os._exit below skips atexit
        print("[HydraPot] Done.")
        # Buffers are flushed and the ports are closed. Skip the interpreter's own
        # teardown (unloading the local model and CUDA), which took seconds for nothing.
        # Not when an error is propagating: that traceback must still be seen.
        if sys.exc_info()[0] is None:
            sys.stdout.flush()
            os._exit(0)


if __name__ == "__main__":
    main()

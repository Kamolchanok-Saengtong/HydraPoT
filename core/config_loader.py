"""
core/config_loader.py — Reads config.yaml and returns a typed Config object.

Usage:
    from core.config_loader import load_config
    config = load_config()
    print(config.honeypot.hostname)   # → "svr04"
    print(config.agents.on_device.model)  # → "Qwen/Qwen2.5-Coder-7B-Instruct"
"""

import os
import sys
import yaml

from core import snapshot as _snapshot

_WARNED_STALE = set()
from dataclasses import dataclass, field
from typing import Optional

# Anchored to the repo, not the folder you run from: a relative path silently read nothing from any
# other directory, and every setting fell back to its default (hostname svr04, no users, a default model).
CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")
_REPO = os.path.dirname(CONFIG_PATH)
# The template everyone gets (in git), and an operator's own config (never in git).
#   config/hydrapot.yaml        how HydraPoT behaves
#   config/machine/machine.yaml the host it mimics: identity, users, packages, network
#   config/machine/files.yaml   that host's folders and decoy files
# config/local/ has the same layout. Its hydrapot.yaml only needs what differs from
# the template; its machine/, when present, replaces the template's host whole (merging
# two hosts would leak one's users and decoys into the other). A single config.yaml at
# the repo root is the older layout, a complete config on its own, and wins when present.
TEMPLATE_DIR = os.path.join(_REPO, "config")
LOCAL_DIR = os.path.join(_REPO, "config", "local")
# honeypot: keys that say WHO the host is, kept in machine.yaml under `host:`
HOST_KEYS = ("hostname", "os", "kernel", "kernel_build", "arch", "ssh_version")
# Repo root, not core/ -- .env is a project file.
_HERE = os.path.abspath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), ".."))
ENV_PATH = os.path.join(_HERE, ".env")

# Secrets live in .env (or the real environment) under FIXED names, and these
# are the only names HydraPoT reads. config.yaml used to carry `api_key_env`,
# the NAME of a variable to look up; that indirection meant .env and
# config.yaml had to agree, and when they disagreed the key simply appeared
# unset with nothing pointing at why.
CLOUD_API_KEY_ENV = "CLOUD_AGENT_API_KEY"   # cloud agent — answers the attacker
AI_API_KEY_ENV    = "AI_API_KEY"            # security analyst — answers the operator
ONDEVICE_KEY_ENV  = "ONDEVICE_KEY"          # local model served over HTTP (mode: remote)


def export_cowrie_port(port: int) -> None:
    """Hand config.yaml's Cowrie port to docker compose (${COWRIE_PORT}).

    Through the environment, not .env: compose reads the environment first, and
    .env stays a file of API keys that nothing rewrites.
    """
    os.environ["COWRIE_PORT"] = str(port)


def export_proxy_env(dash, certs_dir: str = None) -> None:
    """The same for the compose `caddy` service: dashboard.https_port / tls_*.

    The cert and key are copied into ./certs, which compose mounts at /certs;
    the host paths in config.yaml mean nothing inside the container.
    """
    import shutil
    certs_dir = certs_dir or os.path.join(_HERE, "certs")
    cert, key = (dash.tls_cert or ""), (dash.tls_key or "")
    if bool(cert) != bool(key):
        raise ValueError("dashboard.tls_cert and dashboard.tls_key go together")
    values = {"HTTPS_PORT": str(dash.https_port),
              "TLS_SITE": (list(dash.tls_names or []) or ["localhost"])[0],
              "TLS_CERT": "internal", "TLS_KEY": ""}
    if cert:
        for f in (cert, key):
            if not os.path.isfile(f):
                raise ValueError(f"TLS file not found: {f}")
        os.makedirs(certs_dir, mode=0o700, exist_ok=True)
        for src, name in ((cert, "hydrapot.crt"), (key, "hydrapot.key")):
            dst = os.path.join(certs_dir, name)
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o644 if name.endswith(".crt") else 0o600)
        values.update(TLS_CERT="/certs/hydrapot.crt", TLS_KEY="/certs/hydrapot.key")
    os.environ.update(values)


def clean_env_file(path: str = None) -> bool:
    """Remove the port and TLS lines earlier versions wrote into .env.

    Only the block under a "managed by hp" note goes: a line the operator typed
    themselves is left alone. Returns True if the file changed.
    """
    path = path or ENV_PATH
    generated = ("COWRIE_PORT", "HTTPS_PORT", "TLS_SITE", "TLS_CERT", "TLS_KEY")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return False
    kept, ours = [], False
    for line in lines:
        if line.startswith("# managed by hp"):
            ours = True
            continue
        if ours and line.split("=", 1)[0].strip() in generated:
            continue
        ours = False
        kept.append(line)
    if kept == lines:
        return False
    while kept and not kept[-1].strip():
        kept.pop()
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(kept)
    return True


def load_dotenv(path: str = None, override: bool = False) -> dict:
    """Read KEY=VALUE lines from .env into the environment.

    Hand-rolled rather than adding python-dotenv: this is fifteen lines, the
    dependency is not installed, and every other secret in HydraPoT already
    resolves through os.environ (see alert_channels.py, agent_manager). One
    convention, no new package.

    A REAL environment variable always wins. `export CLOUD_AGENT_API_KEY=...` in a
    shell, a systemd unit, or a container secret must not be silently replaced
    by a stale line in a checked-out file -- that is the failure mode where you
    rotate a key and nothing changes. Pass override=True only if you mean it.

    Format: KEY=VALUE per line. `#` starts a comment, blank lines are skipped,
    and surrounding quotes are stripped so both KEY=value and KEY="value" work.
    Returns what it actually set, so a caller can report it without echoing
    secrets.
    """
    path = path or ENV_PATH
    applied = {}
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return applied              # no .env is normal, not an error
    except Exception as e:
        print(f"[config] cannot read {path}: {e}")
        return applied

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        # `export FOO=bar` so the same file can be sourced by a shell
        if key.startswith("export "):
            key = key[len("export "):].strip()
        value = value.strip().strip('"').strip("'")
        if not key:
            continue
        if key in os.environ and not override:
            continue                # a real env var wins
        os.environ[key] = value
        applied[key] = value
    return applied


# Loaded at import so every consumer -- CloudAgent, the analyst, the CLI --
# sees the same environment without each one remembering to call it.
load_dotenv()


# ─── Typed config sections ────────────────────────────────────────────────────

@dataclass
class HoneypotCfg:
    hostname: str = "svr04"
    os: str = "Ubuntu 12.04 LTS"
    host: str = "127.0.0.1"
    port: int = 2223
    # ── Kernel identity, as reported by `uname` ──────────────────────────
    # `uname` used to fall through to Cowrie, which answered with ITS OWN
    # identity: "Linux svr04 3.2.0-4-amd64 ... Debian 3.2.68-1+deb7u1" — a
    # 2013 Debian 7 box, on a honeypot whose banner says Ubuntu 22.04 and
    # whose prompt says `psu`. `uname -a` is one of the first things an
    # attacker types, so that contradiction gave the whole thing away.
    #
    # These three must stay CONSISTENT WITH `os` above. They are separate
    # keys rather than derived from `os` on purpose: there is no reliable
    # mapping from a release name to a kernel build string, and guessing one
    # would produce a plausible-looking but fake pairing that fingerprints
    # just as badly as the mismatch it replaced.
    kernel: str = "5.15.0-91-generic"          # uname -r
    kernel_build: str = "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"   # uname -v
    arch: str = "x86_64"                       # uname -m / -p / -i
    # ── SSH identity, the FIRST thing an attacker sees ───────────────────
    # asyncssh defaults to advertising "AsyncSSH_<version>", which nmap reads
    # back as `AsyncSSH sshd 2.22.0` -- no production Linux host runs asyncssh
    # as its sshd, so the banner alone identifies this as an emulation before
    # a single command is typed. Vetterl & Clayton (USENIX WOOT '18) make the
    # general point: a honeypot on an off-the-shelf transport library speaks
    # subtly unlike the system it impersonates.
    #
    # Must stay CONSISTENT WITH `os` above, same reasoning as the kernel keys:
    # OpenSSH 8.9p1 is what Ubuntu 22.04 ships, so claiming 22.04 while
    # advertising some other OpenSSH release is its own contradiction. Change
    # `os` and this needs changing with it.
    ssh_version: str = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"
    # ── Concurrency bounds ───────────────────────────────────────────────
    # Calls into the local model are serialised (see ondevice_agent's
    # _MODEL_LOCK — concurrent access aborts the process), so sessions QUEUE
    # behind each other. Without a bound that queue grows until the honeypot
    # answers nobody: down, but silently, with no crash to alert on.
    #
    # max_sessions caps how many attackers are connected at once; anything
    # beyond it is refused at TCP accept, which looks like a busy server
    # rather than a honeypot. 0 disables the cap.
    max_sessions: int = 50
    # The most connections one source address may hold at once, so a single
    # bot cannot take every slot and blind the sensor to everyone else.
    # 0 disables it.
    max_sessions_per_source: int = 10
    # Longest a command will wait for its turn at the model before giving up
    # and being answered some cheaper way. Stops one slow generation from
    # stalling every other session behind it. 0 waits forever.
    model_wait_timeout: float = 20.0
    # Self-identifies this deployment in every log record it writes (e.g.
    # "Database Server", "DMZ Web Server") — set once via `hp --init`, not a
    # runtime flag. Lets a central SOC dashboard aggregate many HydraPoT
    # instances and tell them apart WITHOUT relying on which folder/host a
    # log file happened to be collected from.
    instance_name: str = "default"
    # A returning attacker (same source address) finds what they left: files they made,
    # packages they installed, their shell history, their earlier logins. Never shared
    # between addresses. Off = every login starts from a clean machine.
    remember_attackers: bool = True
    remember_days: int = 30

@dataclass
class CowrieCfg:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 2222
    username: str = "root"
    password: str = "root"

@dataclass
class OnDeviceCfg:
    enabled: bool = True
    model: str = "Qwen/Qwen2.5-Coder-7B-Instruct"
    quantization: str = "4bit"
    gguf_file: str = ""   # which cached .gguf file to load when `model` has multiple variants
    temperature: float = 0.7
    max_tokens: int = 256
    do_sample: bool = True
    # Where the on-device model runs:
    #   local  -> load the model in this process, use this machine's GPU (default)
    #   ollama -> don't load anything; use a model pulled into Ollama (`model` is its
    #             tag, e.g. qwen2.5:7b; base_url is optional, default localhost:11434)
    #   remote -> don't load anything; POST to an OpenAI-compatible server
    #             (e.g. llama_cpp.server) running the model on a GPU box.
    # This lets the honeypot run on a machine with no GPU while the model runs
    # on a separate GPU host -- see agent_manager/serve_ondevice.py.
    mode: str = "local"
    base_url: Optional[str] = None          # e.g. http://<gpu-host>:8000/v1 (remote only)

@dataclass
class CloudCfg:
    enabled: bool = False
    provider: str = "openai"
    model: str = "gpt-4o-mini"
    base_url: Optional[str] = None          # ← add this
    temperature: float = 0.3
    max_tokens: int = 512
    # Attackers decide how many cloud calls you pay for. Past either limit the
    # local model or Cowrie answers instead, which the attacker cannot tell.
    # 0 = no limit.
    daily_call_limit: int = 1000            # all sessions, last 24 hours
    session_call_limit: int = 60            # one SSH session

@dataclass
class AIAssistantCfg:
    """The AI Security Analyst.

    Deliberately NOT under `agents`. Those are honeypot agents: they answer an
    attacker's commands and impersonate a shell. This one reads HydraPoT's own
    findings through the REST API and answers YOU. Different audience,
    different trust boundary, usually a different (stronger) model -- and you
    will often want one enabled while the other is off, which a shared block
    makes impossible.
    """
    enabled: bool = False
    provider: str = "openai"
    model: str = "openai/gpt-5.6-luna"
    base_url: Optional[str] = None      # None = the provider's own endpoint
    temperature: float = 0.2            # analysis, not creative writing
    max_tokens: int = 4096
    # The assistant reaches HydraPoT only through the read-only v1 API -- never
    # the database. That is what keeps its answers traceable to evidence
    # instead of to a query it wrote itself.
    api_base: str = "http://127.0.0.1:8050/api/v1"
    max_tool_calls: int = 12            # stops a runaway tool loop


@dataclass
class AgentsCfg:
    cowrie: CowrieCfg = field(default_factory=CowrieCfg)
    on_device: OnDeviceCfg = field(default_factory=OnDeviceCfg)
    cloud: CloudCfg = field(default_factory=CloudCfg)

@dataclass
class RoutingCfg:
    # user_control: you set fi_routing below. smart_router: the network trained
    # by `hp --router` picks the agent; its omega is saved by that CLI, not here.
    mode: str = "user_control"
    fallback: str = "cowrie"
    fi_fallback: int = 3   # FI band assigned when no pattern matches (e.g. garbled obfuscation output)
    fi_routing: dict = field(default_factory=lambda: {
        0: "cowrie",
        1: "cowrie",
        2: "on_device",
        3: "on_device",
        4: "on_device",
    })

    def __post_init__(self):
        if self.mode == "fi_routing":   # the name older configs used for user_control
            self.mode = "user_control"
        if self.mode not in ("user_control", "smart_router"):
            raise ValueError(f"routing.mode must be user_control or smart_router, got {self.mode!r}")

@dataclass
class LoggingCfg:
    session_dir: str = "data/logs/sessions"
    impactful_dir: str = "data/logs/impactful"
    auth_log: str = "data/logs/auth_log.json"
    fi_threshold: int = 2
    # ── Retention ────────────────────────────────────────────────────────
    # OFF by default. This database holds live capture, the CyberLab corpus
    # (2019 timestamps) and the experiment-sandbox runs in the same tables, so an
    # age rule switched on blindly deletes the oldest real attacker data
    # first. Turn it on deliberately, and list anything irreplaceable under
    # retention_protect_instances.
    retention_days: int = 0            # 0 = keep everything
    retention_max_rows: int = 0        # 0 = no per-table row cap
    retention_protect_instances: list = field(default_factory=list)
    retention_vacuum: bool = True      # reclaim disk after a prune
    retention_on_start: bool = False   # prune once at honeypot startup

@dataclass
class GuardrailDetectorCfg:
    """The injection detector: NVIDIA NeMo Guardrails, fixed (guardrail/detector.py).

    Records "this attacker is probing the LLM" as threat intelligence. It does not gate
    the defences, which always run. Not a user setting: the experiment folder varies it
    in code (experiment_data/guardrail/), the product never does.
    """
    enabled: bool = True
    provider: str = "nemo"
    model: str = ""                    # NeMo's regex rail has no model
    device: str = "cpu"                # never the GPU: the responder needs it
    threshold: float = 0.5
    log_path: str = "data/logs/injections.jsonl"


@dataclass
class GuardrailCfg:
    """Prompt-injection defences, as shipped. See guardrail/.

    config.yaml may carry an optional `guardrail:` section (enabled, sanitize, isolate,
    validate, retry_on_break, fence_on_detect). Absent, these defaults apply: sanitising
    and fencing attacker text run always; the detector records for the log, it does not
    gate them; the output validator is off. Experiments change these in code on a copy
    of the object (experiment_data/PartA/run/guardrail_overhead.py).
    """
    enabled: bool = True
    sanitize: bool = True      # strip forged chat-template tokens from prompts
    isolate: bool = True       # fence attacker text as untrusted data
    validate: bool = False     # check the model's OUTPUT for persona breaks
    retry_on_break: bool = False
    fence_on_detect: bool = True
    detector: GuardrailDetectorCfg = field(default_factory=GuardrailDetectorCfg)


@dataclass
class DashboardAuthCfg:
    """Operator login for the dashboard. See hydrasentinel/auth.py.

    There is no `enabled` flag, unlike the REST API's key. The API defaults to
    open because its consumer is a script that can be handed a header; the
    dashboard's consumer is a browser pointed at a SQL console over captured
    credentials, so "open" is not a state it should be able to reach.
    """
    # Accounts AND sessions live here -- NOT the capture database. The Database
    # page runs a read-only SQL console over that one, so operator accounts or
    # sessions living there would be selectable from the very UI they gate.
    session_db: str = "data/users.db"
    session_lifetime_minutes: int = 480   # hard cap, even on an active session
    session_idle_minutes: int = 60        # cap since the last request
    max_attempts: int = 5                 # failures per IP before a lockout
    lockout_minutes: int = 15
    # Length only, no character-class rules: NIST SP 800-63B dropped
    # composition requirements because they push people toward P@ssw0rd1 and
    # away from length, which is what actually costs an attacker.
    min_password_length: int = 12
    # scrypt cost. RFC 7914's interactive-login baseline; ~100ms and ~16MB per
    # verification here, which is the point -- it is what makes a stolen hash
    # expensive to grind.
    scrypt_n: int = 16384
    scrypt_r: int = 8
    scrypt_p: int = 1
    # Paths reachable WITHOUT a session cookie, as regexes against the full
    # path. Regexes rather than prefixes so a rule can be exact: `/assets/`
    # must stay open for the login page's own logo, but nothing else should
    # inherit that openness by sharing a prefix.
    open_paths: list = field(default_factory=lambda: [
        r"^/_hp/(?:login|logout)$",
        r"^/assets/",
        r"^/favicon\.ico$",
        # The whole machine surface, not just /api/v1. Everything under /api
        # is either v1 -- which has its OWN gate (api/auth.py's X-API-Key), so
        # a SIEM never needs a browser cookie -- or an error telling a client
        # where an endpoint moved. Gating the errors means a SIEM calling a
        # retired path gets a login page instead of the 410 naming its
        # replacement, which is the one response that would have fixed it.
        r"^/api(?:/|$)",
        # Swagger and the schema behind it. They describe the public contract
        # and carry no captured data; a client that cannot authenticate still
        # needs to be told how.
        r"^/(?:docs|redoc|openapi\.json)$",
    ])


@dataclass
class DashboardCfg:
    """The analytics console. Separate from `honeypot` -- that section
    describes the fake machine an attacker sees; this one describes the real
    operator-facing surface."""
    # HTTPS only. The app itself listens on loopback behind the Caddy that
    # `hp --dashboard` manages (cli/dashboard_tls.py), which serves every
    # interface so others on the network can use it; the scheme is not a setting.
    https_port: int = 8443
    # Your organisation's certificate. Both empty = Caddy's own local CA.
    tls_cert: str = ""
    tls_key: str = ""
    # DNS names clients use besides this host's own name and addresses
    tls_names: list = field(default_factory=list)
    # Private/loopback source IPs are treated as experiment traffic and hidden.
    # True for a LAN or lab sensor, where private addresses ARE the attackers.
    show_private_sources: bool = False
    # How long the API keeps its indicator list before rebuilding it. A SOAR that reacts within
    # seconds of a session wants a few seconds here; the cost is more extraction work.
    ioc_cache_seconds: float = 300
    auth: DashboardAuthCfg = field(default_factory=DashboardAuthCfg)


@dataclass
class GitCloneCfg:
    """`git clone` of a public repo, built from the hosting site's real file list.

    Cowrie has no git, so without this the cloud model invents the repo. Only
    hosts listed here are ever contacted, so an attacker cannot aim the sensor
    at an arbitrary server.
    """
    enabled: bool = True
    max_files: int = 16            # files fetched per clone; each takes ~2s on Cowrie
    max_file_bytes: int = 262144   # larger files are left out
    max_seconds: int = 60          # stop fetching after this long
    max_dirs: int = 200            # folders created, shallowest first
    file_timeout: float = 1.0      # seconds to wait for one attempt to land
    file_attempts: int = 6         # Cowrie's wget fails often here; ask again
    token_env: str = "GITHUB_TOKEN"   # optional; lifts the API rate limit
    hosts: dict = field(default_factory=lambda: {
        "github.com": {
            "tree": "https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1",
            "raw":  "https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}",
        }})


@dataclass
class CanaryCfg:
    """A bait link in a decoy file; opened on the attacker's own machine, it reveals their real address.

    See core/canary.py. Off by default. `public_url` is the address an attacker's browser can
    reach (your domain in production); blank means this machine's network address.
    """
    enabled: bool = False
    host: str = "0.0.0.0"
    port: int = 8097
    public_url: str = ""
    token: str = ""            # blank: generated once and kept in data/canary_token


@dataclass
class Config:
    honeypot: HoneypotCfg = field(default_factory=HoneypotCfg)
    agents: AgentsCfg = field(default_factory=AgentsCfg)
    # Separate from `agents` on purpose -- see AIAssistantCfg.
    ai_assistant: AIAssistantCfg = field(default_factory=AIAssistantCfg)
    routing: RoutingCfg = field(default_factory=RoutingCfg)
    guardrail: GuardrailCfg = field(default_factory=GuardrailCfg)
    dashboard: DashboardCfg = field(default_factory=DashboardCfg)
    git_clone: GitCloneCfg = field(default_factory=GitCloneCfg)
    canary: CanaryCfg = field(default_factory=CanaryCfg)
    logging: LoggingCfg = field(default_factory=LoggingCfg)
    static_commands: list = field(default_factory=lambda: [...])
    # MEA/PEA residential tariff (ประเภท 1.2) — plain dict like system_state
    # below, since tiers is a list-of-dicts that doesn't map cleanly onto a
    # typed dataclass. See config.yaml's power_tariff section for the shape.
    # Measured cost inputs (GPU watts, cloud $/command). Plain dict for the
    # same reason as power_tariff below — see cost_model.py.
    cost_model: dict = field(default_factory=lambda: {
        "gpu_avg_watt": 112.89,
        "cloud_usd_per_cmd": 0.0301 / 67,
    })
    # The ground-truth container Parts B/C and the guardrail score against.
    # Plain dict for the same reason as cost_model above. Everything else about
    # that container is DERIVED, not declared: the base image comes from
    # honeypot.os, the hostname from honeypot.hostname, the accounts from
    # system_state.users and the files from system_state.starting_files -- a
    # hand-written Dockerfile had drifted to a user (`phil`) that appears
    # nowhere in config. Only the apt package names live here, because mapping
    # base_tools' ~400 COMMANDS onto Debian package names cannot be done
    # without an apt-file index.
    ground_truth: dict = field(default_factory=lambda: {
        "image": "hydrapot-ground-truth:latest",
        "container": "hydrapot_partb_bench",
        # Must all install: a bad name here should fail the build loudly.
        "packages": [
            "net-tools", "iproute2", "iputils-ping", "traceroute",
            "iputils-arping", "dnsutils", "cron", "openssh-client", "gnupg",
            "curl", "wget", "openssl", "strace", "ltrace", "busybox-static",
            "pciutils", "usbutils", "rpcbind", "acl", "libcap2-bin", "kmod",
            "sysstat", "lshw", "finger", "nano", "vim-tiny", "less", "bzip2",
            "xz-utils", "sudo", "perl",
            # Declared in config.yaml's system_state.versions, so the
            # container has to actually run them -- otherwise the honeypot
            # answers "gcc (Ubuntu 9.4.0...) 9.4.0" while ground truth is
            # "bash: gcc: command not found" and the command scores zero on
            # a disagreement that is ours, not the model's.
            "gcc", "g++", "make", "git", "python3", "ruby", "htop",
            "screen", "nmap", "vim",
        ],
        # Fringe/renamed packages — best effort, never fail the build.
        "best_effort_packages": [
            "bsdmainutils", "vim-common", "libglib2.0-bin",
            "pulseaudio-utils", "cups-client",
        ],
    })
    # See config.yaml's aggregation section for what each key means.
    aggregation: dict = field(default_factory=lambda: {
        "window_minutes": 5,
        "session_inactivity_minutes": 15,
        "timeline_target_buckets": 48,
        "categories": {
            "privilege_escalation": {"tactics": ["Privilege Escalation"]},
            "download": {"technique_ids": ["T1105"]},
            "file_operations": {"technique_ids": ["T1083", "T1070.004", "T1005"]},
        },
    })
    power_tariff: dict = field(default_factory=lambda: {
        "tiers": [
            {"max_units": 15,  "rate_thb_per_unit": 2.3488},
            {"max_units": 150, "rate_thb_per_unit": 3.2484},
            {"max_units": 400, "rate_thb_per_unit": 4.2218},
            {"max_units": None, "rate_thb_per_unit": 4.4217},
        ],
        "ft_surcharge_thb_per_unit": 0.1623,
        "vat_rate": 0.07,
    })
    # The fake filesystem plugins/cowrie_fs.py builds (base/out pickle paths,
    # relative to plugins/). The world-state reads the same file Cowrie serves.
    filesystem: dict = field(default_factory=lambda: {"out": "cowrie/fs.pickle"})
    system_state: dict = field(default_factory=lambda: {
        # Beyond-stock only: the stock commands and packages come from the snapshot
        # of the real image (plugins/ubuntu_commands.py).
        "extra_tools": [],
        "extra_packages": [],
        "missing_tools": [],
        # Not /etc/passwd or /etc/shadow: they are built from the accounts. Listed
        # here with no content they became files only we held, and reading them
        # went to a model, which with the models off printed nothing.
        "starting_files": {
            "/var/log":    {"perms": "drwxr-xr-x", "size": "4.0K"},
        },
        # ── Persona: what the fake machine IS ────────────────────────────
        # These four used to be hardcoded in main.py. They describe the box
        # an attacker thinks they landed on, so a deployment must be able to
        # change them without editing Python: a database sensor wants
        # `postgres`, a web sensor wants `www-data`, and a CentOS persona
        # needs entirely different version strings.
        #
        # Note `phil` is deliberately absent — it is Cowrie's stock demo
        # account, and shipping it makes the honeypot fingerprintable.

        # Fake /etc/passwd. `home` is also what `cd ~` and bare `cd` resolve
        # to for that account.
        "users": {
            "root":     {"uid": 0,    "gid": 0,    "home": "/root",        "shell": "/bin/bash"},
            "daemon":   {"uid": 1,    "gid": 1,    "home": "/usr/sbin",    "shell": "/bin/sh"},
            "bin":      {"uid": 2,    "gid": 2,    "home": "/bin",         "shell": "/bin/sh"},
            "www-data": {"uid": 33,   "gid": 33,   "home": "/var/www",     "shell": "/bin/sh"},
            "nobody":   {"uid": 65534,"gid": 65534,"home": "/nonexistent", "shell": "/bin/sh"},
            "sshd":     {"uid": 101,  "gid": 65534,"home": "/var/run/sshd","shell": "/usr/sbin/nologin"},
        },
        # Fake /etc/shadow. Values are shown verbatim by `cat /etc/shadow`.
        "shadow": {
            "root": "$6$4aOmWdpJ$/kyPOik9rR0kSLyABIYNXgg/UqlWX3c1eIaovOLWphShTGXmuUAMq6iu9DrcQqlVUw3Pirizns4u27w3Ugvb6.",
        },
        # `<tool> --version` output. Pins the persona to a distro/release.
        "versions": {
            "nmap":    "Nmap version 7.80 ( https://nmap.org )",
            "python3": "Python 3.10.12",
            "python":  "Python 3.10.12",
            "git":     "git version 2.34.1",
            "vim":     "VIM - Vi IMproved 8.2 (2019 Dec 12)",
            "gcc":     "gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
            "g++":     "g++ (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
            "curl":    "curl 7.81.0 (x86_64-pc-linux-gnu)",
            "wget":    "GNU Wget 1.21.2 built on linux-gnu.",
            "perl":    "This is perl 5, version 34, subversion 0 (v5.34.0)",
            "ruby":    "ruby 3.0.2p107 (2021-07-07 revision 0db68f0233)",
            "php":     "PHP 8.1.2-1ubuntu2.14 (cli)",
            "node":    "v18.19.0",
            "make":    "GNU Make 4.3",
            "docker":  "Docker version 24.0.7, build afdd53b",
            "nginx":   "nginx version: nginx/1.18.0 (Ubuntu)",
            "htop":    "htop 3.2.1",
            "tmux":    "tmux 3.2a",
            "screen":  "Screen version 4.09.00 (GNU) 01-Sep-21",
            "nano":    "GNU nano, version 6.2",
            "emacs":   "GNU Emacs 27.1",
            "mysql":   "mysql  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64",
        },
        # Directories that exist even with no file tracked under them, so
        # `cd /opt` succeeds. Each user's `home` above is added automatically.
        "known_dirs": [
            "/", "/root", "/home", "/tmp", "/var", "/etc", "/usr", "/bin",
            "/sbin", "/proc", "/sys", "/dev", "/opt", "/srv", "/mnt", "/media",
            "/run", "/lib", "/lib64", "/boot", "/var/tmp", "/var/log",
            "/var/run", "/usr/bin", "/usr/sbin", "/usr/local",
        ],
        # `apt install <pkg>` -> which command that provides. Package names
        # are distro-specific, so this is data; the resolution/routing logic
        # around it stays in main.py.
        "tool_packages": {
            "nmap": "nmap", "masscan": "masscan", "ncat": "nmap",
            "netcat": "netcat-openbsd", "nc": "netcat-openbsd",
            "tcpdump": "tcpdump", "socat": "socat", "whois": "whois",
            "python": "python3", "python3": "python3", "python2": "python2",
            "perl": "perl", "ruby": "ruby", "php": "php",
            "node": "nodejs", "lua": "lua5.3",
            "gcc": "gcc", "g++": "g++", "make": "make",
            "gdb": "gdb", "git": "git", "strace": "strace",
            "nginx": "nginx", "apache2": "apache2",
            "mysql": "mysql-server", "mysqldump": "mysql-client",
            "redis-cli": "redis-tools", "docker": "docker.io",
            "vim": "vim", "nano": "nano", "emacs": "emacs",
            "wget": "wget", "curl": "curl",
            "htop": "htop", "screen": "screen", "tmux": "tmux",
            "zip": "zip", "unzip": "unzip", "7z": "p7zip-full",
            "jq": "jq", "tree": "tree",
        },
    })


# ─── Loader ───────────────────────────────────────────────────────────────────

def _merge_dict_into_dataclass(dc_class, data: dict):
    """Recursively create a dataclass instance from a dict, using defaults for missing keys."""
    if data is None:
        return dc_class()

    kwargs = {}
    for f in dc_class.__dataclass_fields__:
        val = data.get(f, None)
        ft  = dc_class.__dataclass_fields__[f].type

        if val is None:
            # use default
            continue

        # if the field is itself a dataclass, recurse
        if hasattr(ft, '__dataclass_fields__'):
            kwargs[f] = _merge_dict_into_dataclass(ft, val)
        else:
            kwargs[f] = val

    return dc_class(**kwargs)


def _read_yaml(path: str) -> dict:
    try:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        # Falling back to defaults here ran a DIFFERENT honeypot than the one
        # configured -- a typo silently swapped the hostname, the ports and the
        # model, and started downloading 7B weights nobody asked for. A
        # malformed config is an error, not a default.
        print(f"\n[config] {path} is not valid YAML:\n")
        for line in str(e).splitlines():
            print(f"    {line}")
        print("\n  Fix the file and run again. To see the offending lines:")
        print(f"    sed -n '1,40p' {path}\n")
        raise SystemExit(1)


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _has_layout(d: str) -> bool:
    return os.path.isfile(os.path.join(d, "hydrapot.yaml")) or \
        os.path.isfile(os.path.join(d, "machine", "machine.yaml"))


def config_files(path: str = None) -> list:
    """The files the config is read from, in the order they apply."""
    path = path or os.environ.get("HYDRAPOT_CONFIG") or None
    if path:
        if os.path.isfile(path):
            return [path]
        dirs = [path]
    elif os.path.isfile(CONFIG_PATH):
        return [CONFIG_PATH]
    else:
        dirs = [TEMPLATE_DIR] + ([LOCAL_DIR] if _has_layout(LOCAL_DIR) else [])
    out = [os.path.join(d, "hydrapot.yaml") for d in dirs]
    machine = next((os.path.join(d, "machine") for d in reversed(dirs)
                    if os.path.isfile(os.path.join(d, "machine", "machine.yaml"))), None)
    if machine:
        out += [os.path.join(machine, "machine.yaml"), os.path.join(machine, "files.yaml")]
    return [f for f in out if os.path.isfile(f)]


def machine_dir(path: str = None):
    """The folder of the host in use (config/machine/ or config/local/machine/), or None
    for a single-file config. A host's decoys and process list may sit inside it."""
    return next((os.path.dirname(f) for f in config_files(path) if f.endswith("machine.yaml")), None)


def host_file(rel: str, path: str = None) -> str:
    """A file a host names (a decoy `source`, `process_list`): inside the host's own
    folder when it is there, else relative to plugins/ as before. So a host can carry
    its own files, and the hosts that use the shared ones keep working."""
    if os.path.isabs(rel):
        return rel
    d = machine_dir(path)
    if d and os.path.isfile(os.path.join(d, rel)):
        return os.path.join(d, rel)
    plugins = os.path.join(_REPO, "plugins", rel)
    return plugins if os.path.exists(plugins) else os.path.join(_REPO, rel)


def read_raw(path: str = None) -> dict:
    """The config as one dict, in the single-file shape, whichever layout it is in.

    Everything that reads raw config goes through here, so code reads
    raw["honeypot"]["hostname"] or raw["filesystem"] the same for both layouts.
    """
    files = config_files(path)
    if len(files) == 1 and not files[0].endswith(("hydrapot.yaml", "machine.yaml", "files.yaml")):
        return _read_yaml(files[0])
    raw = {}
    for f in files:
        doc = _read_yaml(f)
        if f.endswith("machine.yaml"):
            host = doc.pop("host", None) or {}
            raw["honeypot"] = {**(raw.get("honeypot") or {}), **host}
            raw["system_state"] = doc.pop("system_state", None) or {}
            raw = _deep_merge(raw, doc)
        elif f.endswith("files.yaml"):
            raw["filesystem"] = doc.get("filesystem") or {}
        else:
            raw = _deep_merge(raw, doc)
    return raw


def write_setting(updates: dict) -> str:
    """Set settings in the operator's own config, keeping its comments: config/local/
    hydrapot.yaml, made if missing. `updates` is nested, e.g. {"routing": {"mode":
    "smart_router"}}. -> the file written. (A single config.yaml is edited by its
    callers line by line, as before.)"""
    from ruamel.yaml import YAML
    rt = YAML()
    rt.preserve_quotes = True
    rt.width = 4096
    path = os.path.join(LOCAL_DIR, "hydrapot.yaml")
    os.makedirs(LOCAL_DIR, exist_ok=True)
    doc = None
    if os.path.exists(path):
        with open(path) as fh:
            doc = rt.load(fh)
    if doc is None:
        from ruamel.yaml.comments import CommentedMap
        doc = CommentedMap()

    def put(node, new):
        for k, v in new.items():
            if isinstance(v, dict) and isinstance(node.get(k), dict):
                put(node[k], v)
            else:
                node[k] = v
    put(doc, updates)
    with open(path, "w") as fh:
        rt.dump(doc, fh)
    return path


def config_stamp(path: str = None) -> tuple:
    """Changes whenever any config file does: for caches that reload on edit."""
    return tuple((f, os.stat(f).st_mtime_ns) for f in config_files(path))


def load_config(path: str = None) -> Config:
    """
    The config -> Config object. `path`: a single config file, or a folder in the
    config/ layout; by default config.yaml when present, else config/ + config/local/.
    No config at all gives the defaults; missing fields are filled with defaults.
    """
    if not config_files(path):
        return Config()
    raw = read_raw(path)

    # build Config from raw dict
    honeypot = _merge_dict_into_dataclass(HoneypotCfg, raw.get("honeypot"))
    cowrie   = _merge_dict_into_dataclass(CowrieCfg,   raw.get("agents", {}).get("cowrie"))
    # Deployment override: inside Docker the app reaches Cowrie at the Compose
    # service hostname ("cowrie"), not config.yaml's native 127.0.0.1 (which, in
    # a container, is the app itself). COWRIE_HOST lets the container rewire the
    # host WITHOUT a second config file -- config.yaml stays the single source of
    # truth for everything else, and native runs (no env set) are unaffected.
    if os.environ.get("COWRIE_HOST"):
        cowrie.host = os.environ["COWRIE_HOST"]
    ondev    = _merge_dict_into_dataclass(OnDeviceCfg,  raw.get("agents", {}).get("on_device"))
    cloud    = _merge_dict_into_dataclass(CloudCfg,     raw.get("agents", {}).get("cloud"))
    agents   = AgentsCfg(cowrie=cowrie, on_device=ondev, cloud=cloud)
    routing  = _merge_dict_into_dataclass(RoutingCfg,   raw.get("routing"))
    logging_ = _merge_dict_into_dataclass(LoggingCfg,   raw.get("logging"))
    guardrail = _merge_dict_into_dataclass(GuardrailCfg, raw.get("guardrail"))
    _d = raw.get("dashboard") or {}
    dashboard = _merge_dict_into_dataclass(DashboardCfg, _d)
    dashboard.auth = _merge_dict_into_dataclass(DashboardAuthCfg, _d.get("auth"))

    static_cmds   = raw.get("static_commands")
    system_state  = raw.get("system_state")
    power_tariff  = raw.get("power_tariff")
    cost_model    = raw.get("cost_model")
    aggregation   = raw.get("aggregation")

    # handle the field defaults properly
    if static_cmds is None:
        static_cmds = Config().static_commands
    if power_tariff is None:
        power_tariff = Config().power_tariff
    # Merge per-key: a config.yaml that names only one of the two measured
    # values must not silently drop the other back to nothing.
    _default_cost = Config().cost_model
    cost_model = {**_default_cost, **(cost_model or {})}

    _default_agg = Config().aggregation
    aggregation = {**_default_agg, **(aggregation or {})}

    # system_state: merge PER-KEY with the defaults rather than replacing the
    # whole dict. Previously any config.yaml that defined system_state at all
    # replaced the default wholesale, so a key it happened to omit silently
    # became absent — this is exactly how a key like "extra_packages" went missing and the
    # LLM started reporting "wget: command not found". Merging keeps this
    # loader's documented promise ("missing fields, defaults fill in") true for
    # nested keys too, while anything the user DOES specify still wins.
    _default_state = Config().system_state
    if system_state is None:
        system_state = _default_state
    else:
        merged = dict(_default_state)
        merged.update(system_state)
        system_state = merged

    # ── AI Security Analyst ──────────────────────────────────────────────
    _ai = raw.get("ai_assistant") or {}
    ai_assistant = AIAssistantCfg(**{k: v for k, v in _ai.items()
                                     if k in AIAssistantCfg.__dataclass_fields__})
    if os.environ.get("AI_BASE_URL"):
        ai_assistant.base_url = os.environ["AI_BASE_URL"]
    if os.environ.get("AI_MODEL"):
        ai_assistant.model = os.environ["AI_MODEL"]
    # Enabled by the KEY BEING PRESENT rather than by a separate flag: a
    # deployment with no key cannot run the assistant, and making someone set
    # two things to turn one thing on is how features end up mysteriously off.
    if os.environ.get(AI_API_KEY_ENV):
        ai_assistant.enabled = True

    # Environment overrides for the LLM endpoint. config.yaml is the default;
    # .env / a real env var is how you point at a different endpoint or model
    # WITHOUT editing a tracked file -- which matters because config.yaml is
    # committed and an endpoint can be deployment-specific.
    #
    # The api KEY is never read here: it is resolved from the environment at the
    # point of use, so a secret never lands in a Config object that might get
    # logged or dumped.
    # CLOUD_AGENT_*, not AI_*: AI_* now belongs to the analyst, and one
    # variable quietly reconfiguring the wrong model would be very hard to
    # notice -- the honeypot would still answer, just as the wrong thing.
    if os.environ.get("CLOUD_AGENT_BASE_URL"):
        agents.cloud.base_url = os.environ["CLOUD_AGENT_BASE_URL"]
    if os.environ.get("CLOUD_AGENT_MODEL"):
        agents.cloud.model = os.environ["CLOUD_AGENT_MODEL"]

    # Set by the Docker entrypoint (cli/preflight.py docker_overrides) so the
    # container starts with the agents it can actually run, instead of
    # restarting forever over a model the image does not have.
    for name in filter(None, os.environ.get("HYDRAPOT_AGENTS_OFF", "").split(",")):
        if hasattr(agents, name.strip()):
            getattr(agents, name.strip()).enabled = False
    for name in filter(None, os.environ.get("HYDRAPOT_AGENTS_ON", "").split(",")):
        if hasattr(agents, name.strip()):
            getattr(agents, name.strip()).enabled = True
    if os.environ.get("HYDRAPOT_ROUTING_MODE"):
        routing.mode = os.environ["HYDRAPOT_ROUTING_MODE"]

    # The configured stock image is the source of truth for what this host is.
    system_state = dict(system_state)
    snap = _snapshot.load()
    if snap is not None:
        wanted = system_state.get("stock_image")
        if wanted and wanted != snap.image:
            if wanted not in _WARNED_STALE:
                _WARNED_STALE.add(wanted)
                print(f"[config] plugins/snapshot was taken from {snap.image}, but "
                      f"system_state.stock_image is {wanted}: run "
                      f"`python plugins/image_snapshot.py` to read the new image.",
                      file=sys.stderr)
        else:
            _snapshot.apply(snap, honeypot, system_state)

    return Config(
        honeypot=honeypot,
        agents=agents,
        routing=routing,
        guardrail=guardrail,
        dashboard=dashboard,
        logging=logging_,
        canary=_merge_dict_into_dataclass(CanaryCfg, raw.get("canary")),
        static_commands=static_cmds,
        system_state=system_state,
        filesystem=raw.get("filesystem") or Config().filesystem,
        power_tariff=power_tariff,
        cost_model=cost_model,
        aggregation=aggregation,
        ai_assistant=ai_assistant,
    )


def save_config(config_dict: dict, path: str = CONFIG_PATH):
    """Write a config dict to YAML."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write("# ═══════════════════════════════════════════════════════════════════════════════\n")
        f.write("# HydraPoT Configuration\n")
        f.write("# ═══════════════════════════════════════════════════════════════════════════════\n")
        f.write("# Edit this file directly OR run `hp --init` to reconfigure.\n\n")
        yaml.dump(config_dict, f, default_flow_style=False, sort_keys=False, allow_unicode=True)
"""
cli/preflight.py -- what must be true before the honeypot starts.

`hp --run` and the wizard's "Run honeypot" both go through here, so a missing piece is
named with the command that fixes it, not met later as a traceback or a silent fallback.
"""
import importlib.util
import sys

ROUTER_STEPS = {
    "not_trained": "Honey Router has not been trained yet.",
    "partial": "Honey Router training did not finish.",
    "trained": "Honey Router is trained but no omega has been approved.",
}
ROUTER_FIX = ("  Train and approve it once with:\n"
              "      hp --router\n"
              "  (it trains the three phases, shows what each omega costs, and you pick one)")


def router_problem(config):
    """Why smart_router cannot run yet, or None when it can (or is not in use)."""
    if config.routing.mode != "smart_router":
        return None
    if sum(bool(getattr(getattr(config.agents, n, None), "enabled", False))
           for n in ("cowrie", "on_device", "cloud")) < 2:
        return None        # one agent: nothing to route between, so nothing to train
    try:
        from honeyrouter import cli as router_cli
        state = router_cli.status()["state"]
    except ImportError as exc:
        return (f"Honey Router needs its training packages ({exc.name}).\n"
                f"  Install them:\n"
                f"      pip install -e '.[router]'\n"
                f"  then run `hp --router`, or use routing.mode: user_control (no training).")
    if state in ROUTER_STEPS:
        return f"{ROUTER_STEPS[state]}\n{ROUTER_FIX}"
    return None            # approved, or stale (trained on older data: still works)


def ollama_problem(config):
    od = config.agents.on_device
    if not od.enabled or (getattr(od, "mode", "local") or "local").lower() != "ollama":
        return None
    from agent_manager import ollama_support as ol
    return ol.check(ol.host(getattr(od, "base_url", None)), od.model)


def local_model_problem(config):
    """The default on-device path: a model downloaded from Hugging Face into its cache."""
    od = config.agents.on_device
    if not od.enabled or (getattr(od, "mode", "local") or "local").lower() != "local":
        return None
    from agent_manager.ondevice_agent import _find_gguf_file, _is_gguf
    from cli.wizard.models import _is_cached
    if _is_gguf(od.model) and importlib.util.find_spec("llama_cpp") is None:
        return (f"The on-device model '{od.model}' is a GGUF, which needs llama-cpp-python.\n"
                f"  It is compiled from source (see README, The local model):\n"
                f"      pip install -e '.[local-model]'\n"
                f"  or switch to Ollama (`hp --init`), or turn the on-device model off.")
    if not _is_gguf(od.model) and importlib.util.find_spec("transformers") is None:
        return (f"The on-device model '{od.model}' is a Hugging Face model, which needs transformers.\n"
                f"      pip install -e '.[hf-model]'\n"
                f"  or pick a GGUF model, or switch to Ollama (`hp --init`), or turn it off.")
    if _is_gguf(od.model):
        ok = _find_gguf_file(od.model, getattr(od, "gguf_file", "") or "") is not None
    else:
        ok = _is_cached(od.model)
    if ok:
        return None
    name = getattr(od, "gguf_file", "") or ""
    cli_fetch = (f"huggingface-cli download {od.model}" + (f" {name}" if name else ""))
    return (f"The on-device model '{od.model}' is not downloaded yet.\n"
            f"  Download it with:\n"
            f"      hp --init            (pick it and say yes to the download)\n"
            f"  or:\n"
            f"      {cli_fetch}\n"
            f"  or switch to Ollama (`hp --init`), or turn the on-device model off.")


def cloud_key_problem(config):
    """Checked here so it is not found only after the local model has loaded."""
    if not getattr(getattr(config.agents, "cloud", None), "enabled", False):
        return None
    from core.config_loader import CLOUD_API_KEY_ENV
    from core.key_rotation import KeyPool
    if len(KeyPool("API_KEY", fallback_env=CLOUD_API_KEY_ENV)):
        return None
    return (f"The cloud agent has no API key.\n"
            f"  Put API_KEY_1=... in .env (see .env.example), or export {CLOUD_API_KEY_ENV}=sk-...\n"
            f"  or turn it off: agents.cloud.enabled: false in config.yaml.")


def problems(config) -> list:
    return [p for p in (router_problem(config), ollama_problem(config),
                        local_model_problem(config), cloud_key_problem(config)) if p]


def docker_overrides(config) -> tuple:
    """In a container, start with what can run rather than refusing.

    `docker compose up` on a fresh clone has no model and no key, and a refusing
    container just restarts forever. Turn off each agent whose check fails, and
    route with the FI table if the router is not ready. Returns the environment
    for core.config_loader and one line per thing turned off.
    """
    off, notes = [], []
    why = ollama_problem(config) or local_model_problem(config)
    if why:
        off.append("on_device")
        notes.append("on-device model off: " + why.splitlines()[0])
    why = cloud_key_problem(config)
    if why:
        off.append("cloud")
        notes.append("cloud model off: " + why.splitlines()[0])
    for name in off:
        getattr(config.agents, name).enabled = False
    env = {"HYDRAPOT_AGENTS_OFF": ",".join(off)} if off else {}
    # compose always runs Cowrie; with every agent off, nothing answered and an
    # unknown command printed nothing instead of "command not found"
    if off and not any(getattr(config.agents, n).enabled for n in ("cowrie", "on_device", "cloud")):
        config.agents.cowrie.enabled = True
        env["HYDRAPOT_AGENTS_ON"] = "cowrie"
        notes.append("Cowrie on: config.yaml has it off, and no other agent can answer")
    why = router_problem(config)
    if why:
        env["HYDRAPOT_ROUTING_MODE"] = "user_control"
        notes.append("routing by the FI table: " + why.splitlines()[0])
    return env, notes


def require(config) -> None:
    """Exit with an explanation, instead of starting a honeypot that would misbehave."""
    found = problems(config)
    if not found:
        return
    print("\nHydraPoT is not ready to run:\n", file=sys.stderr)
    for p in found:
        print("  ✗ " + p.replace("\n", "\n    "), file=sys.stderr)
        print(file=sys.stderr)
    sys.exit(1)

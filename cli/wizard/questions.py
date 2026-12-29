"""The custom-setup questions, one function per section."""

import os
from core.config_loader import CLOUD_API_KEY_ENV

from .models import (_ask_ollama, _download_model, _is_cached, _is_gguf, _keep_remote,
                     _resolve_gguf_file, _scan_cached_models)
from .os_choice import _edit_os, _image_os, kernel_for
from .ui import GoBack, _choice, _confirm, _print, _prompt


def ask_honeypot(existing: dict) -> dict:
    """Section 1: Honeypot identity."""
    hp = existing.get("honeypot", {})

    _print("─── Honeypot Identity ───", style="bold cyan")

    hostname = _prompt("[1] Hostname for the fake server", hp.get("hostname", "svr04"))

    chosen_os = _image_os()
    if chosen_os:
        _print(f"[2] OS: {chosen_os} (from the stock image in plugins/snapshot)", style="dim")
    else:
        chosen_os = _edit_os(hp.get("os", "Ubuntu 12.04 LTS"), "[2] OS to impersonate")

    port = int(_prompt("[3] Honeypot SSH port", str(hp.get("port", 2223))))

    return {
        "hostname": hostname,
        "instance_name": hp.get("instance_name", "default"),
        "os": chosen_os,
        "port": port,
        **kernel_for(chosen_os, hp),
    }


def ask_deployment(existing: dict) -> dict:
    """Section 2: Deployment mode (localhost / LAN / custom)."""
    hp = existing.get("honeypot", {})

    _print("\n─── Deployment Mode ───", style="bold cyan")

    deploy_choices = [
        ("Localhost only (127.0.0.1)", "(safest — self-testing only)"),
        ("LAN (0.0.0.0)",             "(anyone on your network can connect)"),
        ("Custom IP",                 "(you specify the bind address)"),
    ]

    current_host = hp.get("host", "127.0.0.1")
    if current_host == "127.0.0.1":
        deploy_default = 1
    elif current_host == "0.0.0.0":
        deploy_default = 2
    else:
        deploy_default = 3

    deploy_idx = _choice("[4] Bind address", deploy_choices, default=deploy_default)

    if deploy_idx == 1:
        host = "127.0.0.1"
    elif deploy_idx == 2:
        host = "0.0.0.0"
        _print("\n  ⚠️  WARNING: binding to 0.0.0.0 exposes the honeypot", style="bold red")
        _print("  to everyone on your network (and internet if port-forwarded).", style="red")
        if not _confirm("Continue with 0.0.0.0?", default=False):
            host = "127.0.0.1"
            _print("  → Falling back to 127.0.0.1 (localhost)", style="yellow")
    else:
        host = _prompt("  Enter bind IP address", current_host)

    return {"host": host}


def ask_cowrie(existing: dict) -> dict:
    """Section 3: Cowrie backend connection."""
    cw = existing.get("agents", {}).get("cowrie", {})

    _print("\n─── Cowrie Backend ───", style="bold cyan")
    _print("  Cowrie is the low-interaction SSH emulator (Docker container).", style="dim")

    enable = _confirm("[5] Enable Cowrie agent?", default=cw.get("enabled", True))
    if not enable:
        _print("  → Cowrie disabled — HoneyRouter will never route to it.", style="yellow")
        return {
            "enabled": False,
            "host": cw.get("host", "127.0.0.1"),
            "port": cw.get("port", 2222),
            "username": cw.get("username", "root"),
            "password": cw.get("password", "root"),
        }

    host     = _prompt("[6] Cowrie host",     cw.get("host", "127.0.0.1"))
    port     = int(_prompt("[7] Cowrie port", str(cw.get("port", 2222))))
    username = _prompt("[8] Cowrie username",  cw.get("username", "root"))
    password = _prompt("[9] Cowrie password",  cw.get("password", "root"))

    return {
        "enabled": True,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
    }


def ask_on_device(existing: dict) -> dict:
    """Section 4: On-device LLM."""
    od = existing.get("agents", {}).get("on_device", {})

    _print("\n─── On-Device LLM ───", style="bold cyan")
    _print("  Local model for version queries, scripts, and context-aware responses.", style="dim")

    cached = _scan_cached_models()
    model_choices = [(m, "(cached ✓)") for m in cached]
    model_choices.append(("Ollama", "(use a model from Ollama; can pull it for you)"))
    model_choices.append(("Custom model", "(enter HuggingFace model name)"))
    model_choices.append(("None — disable", "(cowrie + cloud only)"))

    ollama_idx  = len(cached) + 1
    custom_idx  = len(cached) + 2
    disable_idx = len(cached) + 3

    current_model = od.get("model", "")
    model_default = 1
    for i, m in enumerate(cached, 1):
        if m == current_model:
            model_default = i
            break
    if (od.get("mode") or "local").lower() == "ollama":
        model_default = ollama_idx
    if not od.get("enabled", True):
        model_default = disable_idx

    model_idx = _choice("[9] On-device LLM", model_choices, default=model_default)

    if model_idx == ollama_idx:
        return _ask_ollama(od)

    if model_idx == disable_idx:
        return _keep_remote(od, {
            "enabled": False, "model": "", "quantization": "4bit", "gguf_file": "",
            "temperature": 0.7, "max_tokens": 256, "do_sample": True})

    if model_idx == custom_idx:
        while True:
            model = _prompt("  Enter HuggingFace model name (e.g. Qwen/Qwen2.5-3B-Instruct)",
                            current_model)
            if _is_cached(model):
                _print(f"  ✓ Already cached — no download needed.", style="green")
                break
            else:
                _print(f"  Model not found in cache.", style="yellow")
                if _confirm(f"  Download {model} now?", default=True):
                    if _download_model(model):
                        break
                    if not _confirm("  Try a different model name?", default=True):
                        raise GoBack()
                else:
                    if not _confirm("  Pick a different model?", default=True):
                        raise GoBack()
    else:
        model = cached[model_idx - 1]

    gguf_file = _resolve_gguf_file(model, od.get("gguf_file", ""))

    if _is_gguf(model):
        # For GGUF models the bit-depth is whatever the .gguf FILE already is
        # (Q2/Q4/Q5/Q6/Q8/F16/... — picked above) — ondevice_agent.py's GGUF
        # loader never reads `quantization` at all, only _load_transformers()
        # does. Asking 4-bit/8-bit/None here would be a second, unused
        # quantization question, so skip it and just keep whatever value was
        # already on record (harmless — never consumed on this path).
        _print(f"  [10] Quantization: determined by the GGUF file you picked "
               f"({gguf_file or 'auto'}) — nothing more to choose here.", style="dim")
        quantization = od.get("quantization", "4bit")
    else:
        # bitsandbytes (the library behind this path) only implements 4-bit
        # and 8-bit quantization — there is no 6-bit/2-bit option to add here,
        # that's a hard limitation of bitsandbytes itself, not this wizard.
        quant_choices = [
            ("4-bit", "(fastest, least RAM)"),
            ("8-bit", "(balanced)"),
            ("None",  "(full precision — needs lots of RAM)"),
        ]
        quant_map     = {1: "4bit", 2: "8bit", 3: "none"}
        current_quant = od.get("quantization", "4bit")
        quant_default = {v: k for k, v in quant_map.items()}.get(current_quant, 1)

        quant_idx = _choice("[10] Quantization", quant_choices, default=quant_default)
        quantization = quant_map[quant_idx]

    temperature = float(_prompt("[11] Temperature", str(od.get("temperature", 0.7))))
    max_tokens  = int(_prompt("[12] Max tokens",   str(od.get("max_tokens", 256))))

    return _keep_remote(od, {
        "enabled":      True,
        "model":        model,
        "quantization": quantization,
        "gguf_file":    gguf_file,
        "temperature":  temperature,
        "max_tokens":   max_tokens,
        "do_sample":    True,
    })


def ask_cloud(existing: dict) -> dict:
    """Section 5: Cloud LLM."""
    cl = existing.get("agents", {}).get("cloud", {})

    _print("\n─── Cloud LLM ───", style="bold cyan")
    _print("  API-based model for high-impact / obfuscated attack commands.", style="dim")

    enable = _confirm("[13] Enable cloud LLM?", default=cl.get("enabled", False))

    if not enable:
        d = {
            "enabled": False,
            "provider": cl.get("provider", "openai"),
            "model": cl.get("model", "gpt-4o-mini"),
                "temperature": cl.get("temperature", 0.3),
            "max_tokens": cl.get("max_tokens", 512),
        }
        if "base_url" in cl:
            d["base_url"] = cl["base_url"]
        return d

    provider_choices = [
        ("OpenAI",    "(GPT-4o, GPT-4o-mini, etc.)"),
        ("Anthropic", "(Claude Sonnet, Haiku, etc.)"),
        ("Google",    "(Gemini Pro, Flash, etc.)"),
        ("Other",     "(custom provider)"),
    ]

    current_provider = cl.get("provider", "openai").lower()
    prov_default = {"openai": 1, "anthropic": 2, "google": 3}.get(current_provider, 1)

    prov_idx = _choice("[14] Cloud provider", provider_choices, default=prov_default)

    PROVIDER_MAP = {1: "openai", 2: "anthropic", 3: "google", 4: "other"}

    provider    = PROVIDER_MAP[prov_idx]
    model       = _prompt("[15] Model name",         cl.get("model", "gpt-4o-mini"))
    base_url    = _prompt("[16] API base URL (blank = your provider's own endpoint; "
                          "set it for an OpenAI-compatible proxy or a self-hosted server)",
                          cl.get("base_url", ""))
    temperature = float(_prompt("[17] Temperature",   str(cl.get("temperature", 0.3))))
    max_tokens  = int(_prompt("[18] Max tokens",      str(cl.get("max_tokens", 512))))

    # The name is fixed; .env is the only place the key comes from.
    if not os.environ.get(CLOUD_API_KEY_ENV):
        _print(f"\n  ⚠️  {CLOUD_API_KEY_ENV} is not set.", style="yellow")
        _print(f"  Put it in .env or export it: {CLOUD_API_KEY_ENV}=sk-...", style="dim")

    d = {
        "enabled": True,
        "provider": provider,
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if base_url.strip():
        d["base_url"] = base_url.strip()
    return d


def ask_host() -> str | None:
    """Which host a new config starts from: the template's, or one of config/examples/.
    -> the example's folder, or None for the template. Asked once, before you have a
    host of your own in config/local/machine/."""
    import os
    from cli.wizard.build import host_choices
    hosts = host_choices()
    if len(hosts) < 2:
        return None
    options = [("The template's host", f"({hosts[0][1]}, config/machine/)")] + [
        (os.path.basename(d), f"({name}, config/examples/{os.path.basename(d)}/)") for d, name in hosts[1:]]
    pick = _choice("Which host should HydraPoT pretend to be?", options, default=1, allow_back=False)
    return None if pick == 1 else hosts[pick - 1][0]

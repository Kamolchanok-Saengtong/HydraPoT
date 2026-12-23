"""Finding, downloading and choosing local model files (Hugging Face, GGUF, Ollama)."""

import os

from .ui import GoBack, _choice, _confirm, _print, _prompt


# models that are used internally by the framework, not for chat
_INTERNAL_MODELS = {"roberta-large"}


def _scan_cached_models() -> list[str]:
    """Scan the Hugging Face hub cache and return downloaded chat model IDs."""
    from huggingface_hub.constants import HF_HUB_CACHE
    cache = HF_HUB_CACHE
    models = []
    try:
        for folder in os.listdir(cache):
            if not folder.startswith("models--"):
                continue

            name = folder[len("models--"):]
            name = name.replace("--", "/", 1)

            # skip internal/evaluation models
            if name in _INTERNAL_MODELS:
                continue

            # skip if no actual model files downloaded yet
            folder_path = os.path.join(cache, folder)
            has_files = any(
                f.endswith((".gguf", ".safetensors", ".bin"))
                for root, _, files in os.walk(folder_path)
                for f in files
            )
            if not has_files:
                continue

            models.append(name)
    except FileNotFoundError:
        pass
    return sorted(models)


def _is_cached(model_id: str) -> bool:
    """Check if a model is fully downloaded (no incomplete files)."""
    folder = "models--" + model_id.replace("/", "--")
    from huggingface_hub.constants import HF_HUB_CACHE
    cache  = HF_HUB_CACHE
    folder_path = os.path.join(cache, folder)

    if not os.path.isdir(folder_path):
        return False

    has_model_files   = False
    has_incomplete    = False

    for root, _, files in os.walk(folder_path):
        for f in files:
            if f.endswith((".gguf", ".safetensors", ".bin")):
                has_model_files = True
            if f.endswith(".incomplete") or f.endswith(".part"):
                has_incomplete = True

    return has_model_files and not has_incomplete


def _is_gguf(model_id: str) -> bool:
    """Check if a model ID looks like a GGUF repo."""
    return "gguf" in model_id.lower()


def _list_remote_gguf_files(model_id: str) -> list[tuple[str, int]]:
    """
    Query the HF Hub for the actual .gguf files in this repo (no download) —
    (filename, size_in_bytes) pairs, size 0 if the API didn't report one.
    Returns [] if the repo can't be reached/listed (caller falls back).
    """
    try:
        from huggingface_hub import HfApi
        info = HfApi().model_info(model_id, files_metadata=True)
        return [
            (s.rfilename, s.size or 0)
            for s in info.siblings
            if s.rfilename.lower().endswith(".gguf")
        ]
    except Exception as e:
        _print(f"  (couldn't list repo files: {e})", style="dim")
        return []


def _ask_gguf_filter(model_id: str) -> str | None:
    """
    Ask the user which GGUF file they want. Returns an exact filename (never
    a fuzzy pattern) or None to download all variants.

    Repos like Unsloth's mix TWO naming schemes for overlapping bit-widths —
    e.g. both 'Qwen3.5-9B-Q6_K.gguf' AND 'Qwen3.5-9B-UD-Q6_K_XL.gguf' exist
    side by side. A substring filter like '*Q6_K*' matches BOTH (16GB+
    instead of the ~7-9GB you meant to get), so this lists the REAL files in
    the repo and has the user pick the exact one — no ambiguity possible.
    """
    _print("\n  This is a GGUF repo — it contains many quant variants.", style="yellow")
    _print("  Downloading all variants can be 20GB+.", style="dim")

    files = sorted(_list_remote_gguf_files(model_id))
    if files:
        choices = [(name, f"({size / 1e9:.2f} GB)" if size else "") for name, size in files]
        choices.append(("All variants", "(download everything — slow!)"))
        idx = _choice(f"Which file do you want? ({len(files)} found in repo)",
                      choices, default=1)
        if idx == len(choices):
            return None
        return files[idx - 1][0]   # exact filename — unambiguous download

    # ── fallback: couldn't list remote files (offline, gated repo, etc.) ──
    _print("  Falling back to a generic quant picker — this may match more", style="dim")
    _print("  than one file if the repo mixes naming styles.", style="dim")
    common = [
        ("Q2_K", "(~2-bit — smallest, lowest quality)"),
        ("Q4_K", "(~4-bit — recommended, best balance of size/quality)"),
        ("Q5_K", "(~5-bit — higher quality, larger)"),
        ("Q6_K", "(~6-bit — near full quality)"),
        ("Q8_0", "(~8-bit — near full quality, largest common quant)"),
        ("F16",  "(~16-bit — full precision, huge)"),
        ("All variants", "(download everything — slow!)"),
    ]
    idx = _choice("Which quant variant do you want?", common, default=2)
    if idx == len(common):
        return None  # download all
    return common[idx - 1][0]   # e.g. "Q6_K" — still a substring pattern in this fallback


def _download_model(model_id: str) -> bool:
    """
    Download a model from HuggingFace inside the wizard.
    Handles GGUF repos by asking which quant variant to download.
    Returns True if successful, False if failed.
    """
    _print(f"\n  Downloading {model_id} from HuggingFace...", style="bold yellow")
    _print("  This may take a while depending on model size.\n", style="dim")

    try:
        from huggingface_hub import snapshot_download

        kwargs = {"repo_id": model_id}

        # ── GGUF: ask which variant to download ───────────────────────────
        if _is_gguf(model_id):
            variant = _ask_gguf_filter(model_id)
            if variant:
                # exact filename (the normal case, from the real repo listing)
                # downloads precisely that one file; a bare quant token (only
                # reached via the offline fallback picker) still needs the
                # substring wildcard.
                pattern = variant if variant.lower().endswith(".gguf") else f"*{variant}*"
                kwargs["allow_patterns"] = [pattern, "*.json", "*.md"]
                _print(f"\n  Downloading {variant} only...", style="dim")
            else:
                _print(f"\n  Downloading all variants...", style="dim")

        snapshot_download(**kwargs)
        _print(f"\n  ✓ Download complete!", style="bold green")
        return True

    except Exception as e:
        _print(f"\n  ✗ Download failed: {e}", style="bold red")
        _print("  Check the model name is correct and you have internet access.", style="yellow")
        return False


def _resolve_gguf_file(model_id: str, current: str = "") -> str:
    """
    Figure out which cached .gguf file to record as agents.on_device.gguf_file
    for this repo — discovered dynamically from what's actually on disk, never
    hardcoded to one filename/naming scheme.

    - 0 files cached yet  -> "" (nothing to pick; ondevice_agent will error
      clearly at load time if this model turns out not to be GGUF-compatible)
    - 1 file cached       -> that file, no prompt needed
    - 2+ files cached     -> ask which one to load (this is exactly the
      ambiguity `_find_gguf_file()` used to resolve by silently taking
      whichever glob() listed first)
    """
    if not _is_gguf(model_id):
        return ""

    from agent_manager.ondevice_agent import _list_gguf_files
    files = [os.path.basename(f) for f in _list_gguf_files(model_id)]
    if not files:
        return ""
    if len(files) == 1:
        return files[0]

    choices = [(f, "") for f in files]
    default = files.index(current) + 1 if current in files else 1
    idx = _choice("  Multiple quant files cached for this model — which one to load?",
                  choices, default=default)
    return files[idx - 1]


def _keep_remote(existing: dict, block: dict) -> dict:
    """Carry hand-edited remote settings through a wizard re-run.

    The wizard never asks about mode/base_url -- running the model on an
    external GPU box is set by hand. Rebuilding the block from the questions
    alone silently deleted them, and on_device fell back to local.
    """
    if (existing.get("mode") or "local").lower() == "ollama":
        return block       # the wizard now picked a local model: do not carry `ollama` over
    for key in ("mode", "base_url"):
        if existing.get(key) is not None:
            block[key] = existing[key]
    return block


def _ask_ollama(od: dict) -> dict:
    """On-device model served by Ollama: name it, and pull it now if it is missing."""
    from agent_manager import ollama_support as ol
    was = (od.get("mode") or "local").lower() == "ollama"
    server = ol.host(od.get("base_url") if was else None)
    have = ol.models(server)
    if have is None:
        _print(f"  Ollama is not answering at {server}.", style="yellow")
        _print("  Install it from https://ollama.com and start it (`ollama serve`).", style="dim")
        if not _confirm("  Set it up anyway and pull the model later?", default=True):
            raise GoBack()
    elif have:
        _print("  Already pulled: " + ", ".join(have), style="dim")
    model = _prompt("  Ollama model tag (e.g. qwen2.5:7b)", od.get("model", "") if was else "qwen2.5:7b")
    if have is not None and not ol.has_model(server, model):
        _print(f"  '{model}' is not pulled yet.", style="yellow")
        if _confirm(f"  Pull {model} now?", default=True):
            last = {"pct": -1}

            def show(status, done, total):
                pct = int(done * 100 / total) if total else -1
                if pct != last["pct"] and (pct % 10 == 0 or pct < 0):
                    last["pct"] = pct
                    _print(f"    {status}" + (f" {pct}%" if pct >= 0 else ""), style="dim")
            if ol.pull(server, model, show):
                _print("  ✓ Pulled.", style="green")
            else:
                _print(f"  Pull failed. Run `ollama pull {model}` yourself before `hp --run`.",
                       style="yellow")
    temperature = float(_prompt("[11] Temperature", str(od.get("temperature", 0.7))))
    max_tokens = int(_prompt("[12] Max tokens", str(od.get("max_tokens", 256))))
    block = {"enabled": True, "mode": "ollama", "model": model, "quantization": "none",
             "gguf_file": "", "temperature": temperature, "max_tokens": max_tokens,
             "do_sample": True}
    if was and od.get("base_url"):
        block["base_url"] = od["base_url"]
    return block

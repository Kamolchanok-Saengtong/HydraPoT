"""
ondevice_agent.py — local LLM via HuggingFace transformers or llama-cpp-python.
Auto-detects GGUF models and uses the correct loader.
"""

import re
import sys
import glob
import os
import threading
import requests    # only used by the optional remote (external-GPU) mode

from agent_manager import ollama_support

from core.config_loader import ONDEVICE_KEY_ENV


# ─────────────────────────────────────────────────────────────────────────────
# Serialises every call into the local model.
#
# llama.cpp's CUDA VMM pool is a STACK allocator: ggml-cuda.cu:575 asserts that
# the buffer being freed is the top of the stack. Two threads allocating and
# freeing at once interleave those frees, the assert fails, and GGML_ASSERT
# calls abort() — which kills the WHOLE honeypot process, not just the one
# session:
#
#     ggml-cuda.cu:575: GGML_ASSERT(ptr == (void *)((char *)(pool_addr)
#                                   + pool_used)) failed
#     Aborted (core dumped)
#
# ssh_server.py dispatches each attacker command through asyncio.to_thread(),
# so two concurrent sessions is all it takes. llama-cpp-python is not
# thread-safe in any case — context, KV cache and sampler state are shared.
#
# Module-level, not per-instance: there is one GPU, and two OnDeviceAgent
# objects would still collide on it.
#
# Trade-off: concurrent sessions now QUEUE on the model instead of crashing
# the process. A queued attacker waits; a crashed honeypot logs nothing at
# all. Most traffic is routed to Cowrie anyway, so few commands reach here.
_MODEL_LOCK = threading.Lock()


def _estimate_gflops(n_params: int | None, prompt_tokens, completion_tokens) -> float | None:
    """
    Kaplan et al. (2020) approximation: FLOPs = 2 * N * T, N = non-embedding
    params, T = total tokens processed (prompt + generated). Same formula
    the old evaluation/computation_cost.py used, generalized to any model —
    n_params is read from whatever model is actually loaded, never hardcoded
    to one architecture's known size.
    """
    if not n_params or not prompt_tokens or not completion_tokens:
        return None
    total_tokens = prompt_tokens + completion_tokens
    return round(2 * n_params * total_tokens / 1e9, 4)


def _is_gguf(model_id: str) -> bool:
    return "gguf" in model_id.lower()


def _list_gguf_files(model_id: str) -> list[str]:
    """List every .gguf file cached for this HuggingFace repo (full paths)."""
    folder  = "models--" + model_id.replace("/", "--")
    from huggingface_hub.constants import HF_HUB_CACHE   # honours HF_HOME (Docker sets it)
    cache   = HF_HUB_CACHE
    pattern = os.path.join(cache, folder, "**", "*.gguf")
    return glob.glob(pattern, recursive=True)


def _find_gguf_file(model_id: str, preferred_file: str = "") -> str | None:
    """
    Find the .gguf file to load for this model. If multiple quant variants
    are cached for the same repo (e.g. downloaded at different times via
    `hp --init`), `preferred_file` (the basename picked/recorded in
    config.yaml's agents.on_device.gguf_file) disambiguates which one to
    load instead of silently taking whichever glob() lists first.
    """
    files = _list_gguf_files(model_id)
    if not files:
        return None

    if preferred_file:
        for f in files:
            if os.path.basename(f) == preferred_file:
                return f
        for f in files:
            if preferred_file in os.path.basename(f):
                return f
        print(f"[on_device] WARNING: configured gguf_file {preferred_file!r} not found "
              f"among cached files for {model_id} — falling back to first match.")

    return files[0]


class OnDeviceAgent:
    # Longest a caller waits for its turn at the model. Overridden from
    # config.honeypot.model_wait_timeout at construction.
    wait_timeout: float = 20.0

    def __init__(self, model: str, quantization: str = "4bit",
                 temperature: float = 0.7, max_tokens: int = 256,
                 do_sample: bool = True, gguf_file: str = "",
                 mode: str = "local", base_url: str = None):
        self.model_name  = model
        self.temperature = temperature
        self.max_tokens  = max_tokens
        self.do_sample   = do_sample
        self.is_gguf     = _is_gguf(model)
        self.gguf_file   = gguf_file
        self.mode        = (mode or "local").lower()
        self.remote      = self.mode in ("remote", "ollama")

        # Optional remote (external-GPU) mode: the model runs on a separate host
        # as an OpenAI-compatible server (see agent_manager/serve_ondevice.py).
        # We load nothing locally and just call the endpoint -- everything else
        # (routing, FI, logging) is unchanged. Local mode below is untouched.
        if self.mode == "ollama":
            # Ollama is an OpenAI-compatible server that also manages the model files.
            server = ollama_support.host(base_url)
            problem = ollama_support.check(server, model)
            if problem:
                raise RuntimeError(problem)
            self._base_url = server + "/v1"
            self._api_key  = ""
            self.llm = self.model = self.tokenizer = None
            self.n_params = None
            print(f"[on_device] OLLAMA — {server} (model '{model}')")
            return
        if self.remote:
            if not base_url:
                raise ValueError(
                    "on_device mode=remote needs agents.on_device.base_url")
            self._base_url = base_url.rstrip("/")
            self._api_key  = os.environ.get(ONDEVICE_KEY_ENV, "")
            self.llm = self.model = self.tokenizer = None
            self.n_params = None
            print(f"[on_device] REMOTE — external GPU server {self._base_url} "
                  f"(model '{model}')")
            return

        print(f"[on_device] Loading {model} ({quantization})...")

        if self.is_gguf:
            self._load_gguf(model)
        else:
            self._load_transformers(model, quantization)

        print(f"[on_device] Ready.")

    def _load_gguf(self, model: str):
        """Load a GGUF model using llama-cpp-python."""
        try:
            import llama_cpp
            from llama_cpp import Llama
        except ImportError:
            # Not shipped by default: it has no wheels and always compiles.
            print("\n[on_device] ✗ llama-cpp-python not installed.")
            print("  Install the optional local-model extra:")
            print("      pip install -e '.[local-model]'")
            print("  It compiles from source, so a C++ toolchain is needed:")
            print("      macOS   xcode-select --install")
            print("      Debian  sudo apt install build-essential cmake")
            print("  For a CUDA build:")
            print("      CMAKE_ARGS=\"-DGGML_CUDA=on\" pip install llama-cpp-python")
            print("  Or run without it: agents.on_device.enabled: false in config.yaml")
            sys.exit(1)

        gguf_path = _find_gguf_file(model, self.gguf_file)
        if not gguf_path:
            print(f"\n[on_device] ✗ No .gguf file found for {model}")
            print("  Try re-downloading the model via `hp --init`.")
            sys.exit(1)

        print(f"[on_device] GGUF file: {os.path.basename(gguf_path)}")
        # The GPU first; when it is full (another job holds it) the same model runs on the
        # CPU, slower but working, instead of the honeypot starting without it.
        err = None
        for layers in (-1, 0):
            try:
                self.llm = Llama(
                    model_path=gguf_path,
                    n_gpu_layers=layers,
                    n_ctx=8192,
                    verbose=False,
                    seed=0,          # fixed seed; greedy decoding on a GPU is still not bit-exact,
                                     # only n_gpu_layers=0 (CPU) is fully repeatable
                )
                break
            except Exception as e:
                err = e
                if layers == -1:
                    print(f"[on_device] GPU load failed ({e}); trying the CPU")
        else:
            print(f"\n[on_device] ✗ Failed to load GGUF model: {err}")
            print("  The GPU may be full and the CPU out of memory: free one, or pick a smaller model.")
            sys.exit(1)
        self.model     = None
        self.tokenizer = None
        # read directly from the loaded model's own metadata: works for any GGUF
        try:
            self.n_params = llama_cpp.llama_model_n_params(self.llm._model.model)
        except Exception:
            self.n_params = None

    def _load_transformers(self, model: str, quantization: str):
        """Load a standard HuggingFace model using transformers."""
        # Here, not at the top: GGUF, Ollama and remote mode never touch
        # transformers, and it is the [hf-model] extra, gigabytes with torch.
        try:
            from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        except ImportError as e:
            print(f"\n[on_device] ✗ '{model}' is a Hugging Face model, which needs {e.name}:")
            print("      pip install -e '.[hf-model]'")
            print("  or pick a GGUF model, or switch to Ollama (`hp --init`).")
            sys.exit(1)
        load_kwargs = {"device_map": "auto"}
        if quantization == "4bit":
            load_kwargs["quantization_config"] = BitsAndBytesConfig(load_in_4bit=True)
        elif quantization == "8bit":
            load_kwargs["quantization_config"] = BitsAndBytesConfig(load_in_8bit=True)

        try:
            self.model     = AutoModelForCausalLM.from_pretrained(model, **load_kwargs)
            self.tokenizer = AutoTokenizer.from_pretrained(model)
            self.llm       = None
            self.n_params  = sum(
                p.numel() for name, p in self.model.named_parameters()
                if "embed" not in name
            )
        except ValueError as e:
            print(f"\n[on_device] ✗ Not enough VRAM for {quantization}.")
            print(f"  → Try 4bit or a smaller model.")
            print(f"  → Detail: {e}")
            sys.exit(1)
        except RuntimeError as e:
            if "out of memory" in str(e).lower():
                print(f"\n[on_device] ✗ GPU out of memory.")
                print(f"  → Try 4bit or a smaller model.")
            else:
                print(f"\n[on_device] ✗ Runtime error: {e}")
            sys.exit(1)
        except Exception as e:
            print(f"\n[on_device] ✗ Unexpected error: {e}")
            sys.exit(1)

    def send(self, system_prompt: str, user_prompt: str) -> str:
        text, _ = self._generate(system_prompt, user_prompt)
        return text

    def send_with_usage(self, system_prompt: str, user_prompt: str):
        """Same as send(), but also returns token usage.

        Returns (text: str, usage: dict | None), usage = {"prompt_tokens",
        "completion_tokens", "total_tokens"}. No "cost" key — on_device has
        no per-token billing, unlike CloudAgent.send_with_usage().
        """
        return self._generate(system_prompt, user_prompt)

    # Coarse pre-check ceiling — deliberately generous (real system_prompt is
    # already ~12,000 chars before SRi/Hi; a long session's accumulated
    # context can reasonably reach several times that). Only exists to keep
    # truly pathological input (confirmed: 73,412 chars) away from ANY
    # llama.cpp call, including tokenize() itself — see below.
    _MAX_PROMPT_CHARS_HARD_CEILING = 40_000

    def _generate(self, system_prompt: str, user_prompt: str):
        # A real attacker can trivially paste/send an extremely long garbage
        # string — confirmed: a 73KB repeated "PuTTYPuTTY..." terminal-title
        # artifact (from a real historical session in the dataset) crashed
        # llama.cpp at the C++ level outright. That's a real segfault, not a
        # Python exception, so the try/except below never even runs — the
        # whole process dies instantly, taking down every connected
        # attacker's session with it, not just this one. Must be checked
        # BEFORE ever reaching the model, in production as well as eval.
        #
        # Two stages, because ONE check turned out not to be enough:
        #  1. A cheap character-count pre-check FIRST, generous enough to
        #     never trip on a normal (even long-session) prompt. This has
        #     to run before calling ANY llama.cpp function — tokenize()
        #     itself segfaulted on the 73KB string in testing, so "just
        #     tokenize first and check the count" isn't safe on its own.
        #  2. Only once that coarse check passes do we tokenize for the
        #     PRECISE check against n_ctx — a flat char-count ceiling alone
        #     was tried first and badly miscalibrated (6000 chars, when the
        #     real base_prompt+system_setting is already ~12,000 chars
        #     before SRi/Hi/command content — silently blocked 87% of all
        #     real calls in one run before this was caught).
        combined_text = system_prompt + user_prompt
        if len(combined_text) > self._MAX_PROMPT_CHARS_HARD_CEILING:
            return "", None

        # Remote (external-GPU) mode: no local model, no GPU lock -- the server
        # handles its own concurrency, so just call it over HTTP.
        if self.remote:
            return self._send_remote(system_prompt, user_prompt)

        # One lock spanning BOTH the token pre-check and generation: tokenize()
        # touches the same model object, so locking only the generate call
        # still leaves a thread racing inside llama.cpp.
        #
        # Bounded wait, not a plain `with`: the lock serialises every session
        # onto one GPU, so a queue forms under load. Waiting forever means one
        # slow generation stalls every session behind it and the honeypot goes
        # quiet without ever crashing. Give up instead and return empty, which
        # main.py already treats as "this agent had nothing" and handles.
        timeout = self.wait_timeout if self.wait_timeout and self.wait_timeout > 0 else -1
        if not _MODEL_LOCK.acquire(timeout=timeout):
            print(f"[on_device] busy — gave up waiting after {timeout}s "
                  f"(model queue saturated)")
            return "", None
        try:
            if self.is_gguf and self.llm is not None:
                try:
                    n_tokens = len(self.llm.tokenize(combined_text.encode("utf-8", errors="ignore")))
                    n_ctx    = self.llm.n_ctx()
                    if n_tokens > n_ctx - self.max_tokens - 64:   # small safety margin
                        return "", None
                except Exception:
                    pass   # tokenization itself failing shouldn't block a real attempt
            try:
                if self.is_gguf:
                    return self._send_gguf(system_prompt, user_prompt)
                else:
                    return self._send_transformers(system_prompt, user_prompt)
            except Exception as e:
                return f"[on_device error: {e}]", None
        finally:
            _MODEL_LOCK.release()

    def _send_remote(self, system_prompt: str, user_prompt: str):
        """Remote mode: call the external OpenAI-compatible on-device server.

        Same (text, usage) contract as _send_gguf. GFLOPs is left None because
        the remote model's parameter count isn't known on this side.
        """
        url = f"{self._base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_prompt},
            ],
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=120)
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.RequestException as e:
            return f"[on_device remote error: {e}]", None

        try:
            response = data["choices"][0]["message"]["content"].strip()
        except (KeyError, IndexError, TypeError):
            return "[on_device remote error: malformed response]", None
        response = re.sub(r'```\w*\n?', '', response).strip()

        u = data.get("usage") or {}
        usage = {
            "prompt_tokens":     u.get("prompt_tokens"),
            "completion_tokens": u.get("completion_tokens"),
            "total_tokens":      u.get("total_tokens"),
            "gflops":            None,
        } if u else None
        return response, usage

    def _send_gguf(self, system_prompt: str, user_prompt: str):
        output = self.llm.create_chat_completion(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user",   "content": user_prompt},
            ],
            max_tokens=self.max_tokens,
            temperature=self.temperature,
            repeat_penalty=1.15,
        )
        response = output["choices"][0]["message"]["content"].strip()
        response = re.sub(r'```\w*\n?', '', response).strip()
        usage_data = output.get("usage") or {}
        usage = {
            "prompt_tokens":     usage_data.get("prompt_tokens"),
            "completion_tokens": usage_data.get("completion_tokens"),
            "total_tokens":      usage_data.get("total_tokens"),
            "gflops":            _estimate_gflops(
                self.n_params,
                usage_data.get("prompt_tokens"),
                usage_data.get("completion_tokens"),
            ),
        } if usage_data else None
        return response, usage

    def _send_transformers(self, system_prompt: str, user_prompt: str):
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user",   "content": user_prompt},
        ]
        text = self.tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True,
        )
        model_inputs = self.tokenizer([text], return_tensors="pt").to(self.model.device)
        # HF's generate() rejects do_sample=True with temperature<=0 outright
        # (a sampling temperature of 0 is undefined) — unlike llama.cpp's own
        # sampler (_send_gguf above), which treats temperature=0 as greedy
        # decoding natively. Map that same intent here explicitly: temperature
        # <= 0 means greedy, regardless of the configured do_sample flag.
        sample_kwargs = (
            {"do_sample": True, "temperature": self.temperature}
            if self.do_sample and self.temperature > 0
            else {"do_sample": False}
        )
        generated_ids = self.model.generate(
            **model_inputs,
            max_new_tokens=self.max_tokens,
            **sample_kwargs,
            repetition_penalty=1.15,
        )
        prompt_tokens = model_inputs.input_ids.shape[1]
        generated_ids = [
            out[len(inp):]
            for inp, out in zip(model_inputs.input_ids, generated_ids)
        ]
        completion_tokens = generated_ids[0].shape[0]
        response = self.tokenizer.batch_decode(
            generated_ids, skip_special_tokens=True
        )[0].strip()
        response = re.sub(r'```\w*\n?', '', response).strip()

        user_cmd = user_prompt.strip().splitlines()[-1].strip()
        lines    = response.splitlines()
        if lines and user_cmd in lines[0]:
            response = "\n".join(lines[1:]).strip()

        usage = {
            "prompt_tokens":     int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "total_tokens":      int(prompt_tokens + completion_tokens),
            "gflops":            _estimate_gflops(self.n_params, int(prompt_tokens), int(completion_tokens)),
        }
        return response, usage
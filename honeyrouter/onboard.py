"""
honeyrouter/onboard.py -- add a model to the router, or switch one, from the menu.

    1. fetch    pull the model (Ollama, or a Hugging Face GGUF); an API model needs nothing
    2. pick     60 prompts the existing arms disagree on most, plus 10 held back to check the fit
    3. run      the new model answers only those prompts, inside their real sessions
    4. judge    each answer is scored 1-5 against the ground truth by the LLM judge
    5. fit      the new model's 3-number vector is fitted with the network frozen
    6. install  the vector goes into the network, the model goes into config.yaml
    7. retrain  the policy and the RL stage are trained again with the new model in its slot

Why 60: the onboarding sweep (results/partC_onboarding) found no gain past about 60
prompts, and a fit from 60 landed within noise of a fit from every labelled command.

    Yang Li, "LLM Bandit: Cost-Efficient LLM Generation via
    Preference-Conditioned Dynamic Routing", arXiv:2502.02743, Sec 2.6
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(os.path.join(_HERE, ".."))

from honeyrouter import cli as HR                    # noqa: E402
from honeyrouter import onboarding as OB             # noqa: E402
from honeyrouter import predictor as P               # noqa: E402
from honeyrouter.action import AGENTS                # noqa: E402

N_FIT, N_CHECK = 60, 10
SLOTS = ("on_device", "cloud")
SESSIONS = os.path.join("dataset", "partC_stateful_sessions.json")
_RUN = os.path.join(_ROOT, "experiment_data", "PartC", "run", "run_partC.py")
_JUDGE = os.path.join(_ROOT, "experiment_data", "PartC", "judge", "llm_judge_score.py")
OVERRIDE = "slot_override.json"


def _say(msg):
    print(msg, flush=True)


# ── 1. fetch ────────────────────────────────────────────────────────────────

def fetch(spec, say=_say):
    """Make the model available. spec: {slot, source: ollama|huggingface|api, model, ...}."""
    src = spec["source"]
    if src == "ollama":
        from agent_manager import ollama_support as O
        server = O.host(spec.get("base_url"))
        if O.models(server) is None:
            raise RuntimeError(O.check(server, spec["model"]))
        if not O.has_model(server, spec["model"]):
            say(f"  pulling {spec['model']} from Ollama ...")
            last = [-1]

            def progress(status, done, total):
                pct = int(100 * done / total) if total else -1
                if pct != last[0] and pct % 10 == 0:
                    last[0] = pct
                    say(f"    {status} {pct}%" if pct >= 0 else f"    {status}")
            if not O.pull(server, spec["model"], progress):
                raise RuntimeError(f"Ollama could not pull '{spec['model']}'")
    elif src == "huggingface":
        from huggingface_hub import hf_hub_download
        if not spec.get("gguf_file"):
            raise RuntimeError("a Hugging Face model needs the .gguf file to use")
        say(f"  downloading {spec['model']} / {spec['gguf_file']} ...")
        hf_hub_download(repo_id=spec["model"], filename=spec["gguf_file"])
    elif src != "api":
        raise ValueError(f"unknown source {src!r}")


def run_args(spec):
    """How run_partC is told which model to measure."""
    if spec["slot"] == "cloud":
        return ["--cloud-model", spec["model"]]
    mode = "ollama" if spec["source"] == "ollama" else "local"
    args = ["--ondevice-model", spec["model"], "--ondevice-mode", mode]
    if spec.get("gguf_file"):
        args += ["--ondevice-gguf", spec["gguf_file"]]
    if spec.get("base_url"):
        args += ["--ondevice-base-url", spec["base_url"]]
    return args


# ── 2. pick ─────────────────────────────────────────────────────────────────

def pick_prompts(say=_say):
    """The fit and check prompts, chosen on the arms already in the network."""
    from honeyrouter.sessions import load_sessions
    E, Y, _raw, _sids, eta = P.build_dataset()
    sess = load_sessions()
    keys = [(str(sid), int(c["position"])) for sid, cmds in sess.items() for c in cmds]
    texts = [c["cmd"] for cmds in sess.values() for c in cmds]
    model, _ = P.load()
    import torch
    sel = OB.select_onboarding_set(model, torch.tensor(E), torch.tensor(Y), texts,
                                   n=N_FIT, n_check=N_CHECK, path=None)
    say(f"  picked {len(sel['fit_idx'])} fit and {len(sel['check_idx'])} check prompts")
    return {"E": E, "eta": eta, "keys": keys, "model": model,
            "fit": sel["fit_idx"], "check": sel["check_idx"]}


# ── 3-4. run and judge ──────────────────────────────────────────────────────

def collect(spec, picks, outdir, say=_say):
    """Run the model on the picked prompts, then judge. Returns {(sid, pos): row}."""
    os.makedirs(outdir, exist_ok=True)
    pfile = os.path.join(outdir, "picks.json")
    json.dump({"slot": spec["slot"], "picks": [list(k) for k in picks]},
              open(pfile, "w"), indent=1)
    rows_file = os.path.join(outdir, "onboard.jsonl")
    if os.path.exists(rows_file):
        os.remove(rows_file)
    say(f"  running {spec['model']} on {len(picks)} prompts ...")
    subprocess.run([sys.executable, "-u", _RUN, "--sessions", SESSIONS, "--arms", "onboard",
                    "--onboard-file", pfile, "--out-dir", outdir, *run_args(spec)],
                   cwd=_ROOT, check=True)
    rows = {}
    for line in open(rows_file, encoding="utf-8"):
        r = json.loads(line)
        rows[(str(r["session_id"]), int(r["position_in_session"]))] = r
    say(f"  judging {len(rows)} answers ...")
    subprocess.run([sys.executable, "-u", _JUDGE, "score", "--results-dir", outdir,
                    "--arms", "onboard", "--concurrency", "8"], cwd=_ROOT, check=True)
    import glob
    jf = sorted(glob.glob(os.path.join(outdir, "judge", "onboard", "judge_scored_*.jsonl")))
    scores = {}
    for line in open(jf[0], encoding="utf-8"):
        r = json.loads(line)
        if isinstance(r.get("judge_score"), (int, float)):
            scores[(str(r["session_id"]), int(r["position_in_session"]))] = float(r["judge_score"])
    for k, r in rows.items():
        r["judge_score"] = scores.get(k)
    return rows


# ── 5. fit ──────────────────────────────────────────────────────────────────

def fit_vector(slot, picks, rows):
    """Fit the slot's vector on the fit prompts and grade it on the check prompts."""
    import numpy as np
    import torch
    k = AGENTS.index(slot)
    model, keys, E, eta = picks["model"], picks["keys"], picks["E"], picks["eta"]

    def labelled(idx):
        keep = [i for i in idx if rows.get(keys[i], {}).get("judge_score") is not None]
        y = [(min(max((rows[keys[i]]["judge_score"] - 1.0) / 4.0, 0.0), 1.0) > eta) for i in keep]
        return keep, torch.tensor(np.array(y, dtype=np.float32))

    fit_i, y_fit = labelled(picks["fit"])
    chk_i, y_chk = labelled(picks["check"])
    if len(fit_i) < 10:
        raise RuntimeError(f"only {len(fit_i)} prompts came back judged; need at least 10")
    mean_existing = model.mu.detach().mean(0)
    g = torch.Generator().manual_seed(1000)
    start = mean_existing + 0.1 * torch.randn(mean_existing.shape[0], generator=g)
    Et = torch.tensor(E)
    vec, beta = OB.fit_identity_cv(model, Et[fit_i], y_fit, start)
    out = {"vector": [round(float(x), 5) for x in vec], "beta": beta,
           "n_fit": len(fit_i), "pass_rate": float(y_fit.mean())}
    if len(chk_i) >= 3:
        out["check"] = OB.evaluate_identity(model, vec, Et[chk_i], y_chk)
        out["check_trusted"] = OB.worth_trusting(out["check"], y_chk, out["pass_rate"])
    return out


# ── 6. install ──────────────────────────────────────────────────────────────

def _yaml_value(v):
    return v if re.fullmatch(r"[A-Za-z0-9_./:+-]+", str(v)) else json.dumps(str(v))


def set_config(slot, values, path=None):
    """Edit agents.<slot> in config.yaml line by line, so comments survive; in the
    config/ layout, in config/local/hydrapot.yaml."""
    path = path or os.path.join(_ROOT, "config.yaml")
    if not os.path.exists(path):
        from core.config_loader import write_setting
        write_setting({"agents": {slot: dict(values)}})
        return
    lines = open(path, encoding="utf-8").read().split("\n")
    start = None
    in_agents = False
    for i, ln in enumerate(lines):
        if re.match(r"^agents:\s*$", ln):
            in_agents = True
        elif in_agents and re.match(r"^\S", ln):
            in_agents = False
        if in_agents and re.match(rf"^  {slot}:\s*$", ln):
            start = i
            break
    if start is None:
        raise RuntimeError(f"no agents.{slot} block in {path}")
    end = start + 1
    while end < len(lines) and (lines[end].startswith("    ") or not lines[end].strip()):
        end += 1
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    for key, val in values.items():
        pat = re.compile(rf"^(    {key}:\s*)[^#\n]*?(\s*(#.*)?)$")
        for j in range(start + 1, end):
            m = pat.match(lines[j])
            if m:
                lines[j] = f"{m.group(1)}{_yaml_value(val)}{m.group(2)}"
                break
        else:
            lines.insert(end, f"    {key}: {_yaml_value(val)}")
            end += 1
    open(path, "w", encoding="utf-8").write("\n".join(lines))


def config_values(spec):
    if spec["slot"] == "cloud":
        v = {"model": spec["model"]}
        if spec.get("base_url"):
            v["base_url"] = spec["base_url"]
        return v
    v = {"model": spec["model"], "mode": "ollama" if spec["source"] == "ollama" else "local"}
    if spec.get("gguf_file"):
        v["gguf_file"] = spec["gguf_file"]
    if spec.get("base_url"):
        v["base_url"] = spec["base_url"]
    return v


def install(spec, fit, rows, config_path=None, say=_say):
    """Put the vector into the network, record the model's measured price, update config.yaml."""
    import numpy as np
    import torch
    slot, k = spec["slot"], AGENTS.index(spec["slot"])
    stamp = time.strftime("%Y%m%d_%H%M%S")
    for name in ("predictor.pt", "predictor.npz", "router_state.json"):
        src = os.path.join(HR.OUT_DIR, name)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(HR.OUT_DIR, f"{name}.before_{slot}_{stamp}"))
    ckpt = torch.load(P.CKPT, map_location="cpu", weights_only=False)
    ckpt["state_dict"]["mu"][k] = torch.tensor(fit["vector"], dtype=ckpt["state_dict"]["mu"].dtype)
    torch.save(ckpt, P.CKPT)
    if os.path.exists(P.OUT):
        z = dict(np.load(P.OUT, allow_pickle=True))
        z["identity"][k] = fit["vector"]
        np.savez(P.OUT, **z)

    costs = [r.get("cost") or 0.0 for r in rows.values()]
    scored = [r["judge_score"] for r in rows.values() if r.get("judge_score") is not None]
    info = {"slot": slot, "model": spec["model"], "source": spec["source"],
            "vector": fit["vector"], "n_prompts": len(rows),
            "judge_mean": sum(scored) / len(scored) if scored else None,
            "cost_usd_per_command": (sum(costs) / len(costs)) if slot == "cloud" and costs else 0.0,
            "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    json.dump(info, open(os.path.join(HR.OUT_DIR, OVERRIDE), "w"), indent=2)
    set_config(slot, config_values(spec), config_path)
    say(f"  installed: {slot} = {spec['model']} (config.yaml updated)")
    return info


# ── 7. retrain ──────────────────────────────────────────────────────────────

def retrain(say=_say):
    """Policy and RL stage again. The predictor is not retrained: its new vector is what they read."""
    return HR.train(skip_stage1=True)


# ── whole flow ──────────────────────────────────────────────────────────────

def add_model(spec, config_path=None, say=_say, do_retrain=True):
    """The seven steps. Returns a summary dict."""
    say("\n  1/7 fetch");   fetch(spec, say)
    say("  2/7 pick");      picks = pick_prompts(say)
    outdir = os.path.join(HR.OUT_DIR, "onboard", spec["slot"])
    say("  3/7 run + 4/7 judge")
    rows = collect(spec, [picks["keys"][i] for i in picks["fit"] + picks["check"]], outdir, say)
    say("  5/7 fit");       fit = fit_vector(spec["slot"], picks, rows)
    say("  6/7 install");   info = install(spec, fit, rows, config_path, say)
    ok = True
    if do_retrain:
        say("  7/7 retrain the policy and the RL stage")
        ok = retrain(say)
    return {"fit": fit, "info": info, "retrained": ok}


# ── menu ────────────────────────────────────────────────────────────────────

def _hf_ggufs(repo):
    try:
        from huggingface_hub import HfApi
        return [f for f in HfApi().list_repo_files(repo) if f.lower().endswith(".gguf")]
    except Exception:
        return []


def ask_spec(select, text):
    """The questions. Returns a spec, or None if the user backs out."""
    import questionary
    Choice = questionary.Choice
    slot = select("Which model are you replacing?", choices=[
        Choice("On-device model   runs on this machine", value="on_device"),
        Choice("Cloud model       called over an API", value="cloud"),
        Choice("Back", value=None)]).ask()
    if slot is None:
        return None
    if slot == "cloud":
        model = text("Model id (as your provider names it, e.g. openai/gpt-4o-mini)").ask()
        return {"slot": slot, "source": "api", "model": model.strip()} if model else None
    src = select("Where does the model come from?", choices=[
        Choice("Ollama           pulled with `ollama pull`", value="ollama"),
        Choice("Hugging Face     a GGUF file from a repo", value="huggingface"),
        Choice("Back", value=None)]).ask()
    if src is None:
        return None
    if src == "ollama":
        model = text("Ollama model (e.g. qwen2.5:7b)").ask()
        return {"slot": slot, "source": src, "model": model.strip()} if model else None
    repo = (text("Hugging Face repo (e.g. unsloth/Qwen3.5-9B-GGUF)").ask() or "").strip()
    if not repo:
        return None
    files = _hf_ggufs(repo)
    gguf = select("Which file?", choices=files).ask() if files else \
        (text("GGUF file name").ask() or "").strip()
    return {"slot": slot, "source": src, "model": repo, "gguf_file": gguf} if gguf else None


def add_model_flow(select, confirm, text):
    """The menu entry. True if the router was retrained and is ready to review."""
    spec = ask_spec(select, text)
    if spec is None:
        return False
    print(f"\n  This runs {spec['model']} on {N_FIT + N_CHECK} prompts, judges the answers,\n"
          f"  fits its vector, writes it into config.yaml and retrains the policy (~2 min).")
    if spec["slot"] == "cloud":
        print("  A cloud model is billed per call; the judge model is billed too.")
    if not confirm("Go ahead?", default=True).ask():
        return False
    try:
        res = add_model(spec)
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"\n  Stopped: {exc}\n  Nothing was installed.\n")
        return False
    f, i = res["fit"], res["info"]
    price = "" if i["cost_usd_per_command"] == 0 else ", ${:.4f} per command".format(i["cost_usd_per_command"])
    print("\n  {} judged {:.2f} / 5 on {} prompts{}".format(
        spec["model"], i["judge_mean"], i["n_prompts"], price))
    if "check" in f:
        c = f["check"]
        print(f"  held-out check: BCE {c['bce']:.3f}, accuracy {c['acc']:.2f}"
              f"  ({'better' if f['check_trusted'] else 'NOT better'} than guessing)")
    if not res["retrained"]:
        print("  Retraining did not finish.\n")
        return False
    return True

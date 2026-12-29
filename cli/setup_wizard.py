"""
cli/setup_wizard.py — HydraPoT interactive setup wizard.

Run directly:   python -m cli.setup_wizard
Via CLI:         hp --init

Walks the user through configuration, writes their own config to config/local/
(or to config.yaml, when that older single file is in use), and offers to
launch the honeypot or dashboard. This file is the flow; each
screen lives in cli/wizard/:

    ui          prompt helpers and the wizard's style
    banner      the welcome banner and the squid
    questions   the custom-setup questions, one per section
    os_choice   the OS the honeypot claims, and its kernel
    models      local model files: cached, downloaded, GGUF, Ollama
    build       the config dict, and reading and writing config.yaml
    review      the summary, review-and-edit screen and what-now menu
"""

import sys
from cli.wizard.banner import show_welcome
import os
from cli.wizard.build import (build_config, build_default_config, host_of, load_existing,
                              save_config, uses_single_file, varied_hostname)
from cli.wizard.questions import (ask_cloud, ask_cowrie, ask_deployment, ask_honeypot,
                                  ask_host, ask_on_device)
from cli.wizard.review import review_and_edit, router_step, show_summary, what_now_menu
from cli.wizard.ui import GoBack, _choice, _print


# ─── Main wizard flow ────────────────────────────────────────────────────────
def run_wizard():
    while True:
        show_welcome()
        existing = load_existing()

        # No host of your own yet: pick one to start from, and give it a hostname of
        # this install's own, so two HydraPoTs from the template are not one host.
        start_from = None
        from core import config_loader as cl
        if not uses_single_file() and not os.path.isfile(os.path.join(cl.LOCAL_DIR, "machine", "machine.yaml")):
            start_from = ask_host()
            host = host_of(start_from or os.path.join(cl.TEMPLATE_DIR, "machine"))
            existing["honeypot"] = {**existing.get("honeypot", {}), **host["honeypot"],
                                    "hostname": varied_hostname(host["honeypot"].get("hostname", "server"))}
            existing["system_state"] = host["system_state"]

        # mode selection — back from here just re-shows welcome
        mode_choices = [
            ("Quick setup",  "(use defaults template)"),
            ("Custom setup", "(answer each question)"),
        ]
        try:
            mode = _choice("How would you like to configure?", mode_choices,
                           default=1, allow_back=False)
        except GoBack:
            continue   # shouldn't happen since allow_back=False, but safe

        if mode == 1:
            config_dict = build_default_config(existing)
        else:
            # custom mode: walk through sections, allow GoBack to step back
            steps = [
                ("honeypot",   ask_honeypot),
                ("deployment", ask_deployment),
                ("cowrie",     ask_cowrie),
                ("on_device",  ask_on_device),
                ("cloud",      ask_cloud),
            ]

            answers = {}
            i = 0
            while i < len(steps):
                name, fn = steps[i]
                try:
                    answers[name] = fn(existing)
                    i += 1
                except GoBack:
                    if i == 0:
                        _print("  ← Already at the first section.", style="yellow")
                    else:
                        i -= 1
                        _print(f"  ← Going back to '{steps[i][0]}'", style="yellow")

            config_dict = build_config(
                answers["honeypot"], answers["deployment"], answers["cowrie"],
                answers["on_device"], answers["cloud"],
                # PRESERVE existing system_state/logging/routing.fallback/
                # static_commands/fi_routing across re-runs — never silently reset
                existing_system_state    = existing.get("system_state"),
                existing_logging          = existing.get("logging"),
                existing_fallback         = existing.get("routing", {}).get("fallback"),
                existing_static_commands  = existing.get("static_commands"),
                existing_fi_routing       = existing.get("routing", {}).get("fi_routing"),
            )

        # review screen catches GoBack too — just loops back into review
        try:
            config_dict = review_and_edit(config_dict)
        except GoBack:
            pass

        # final safety net: carry over any top-level key build_config() doesn't
        # know about at all (a future custom section, a plugin's own config
        # block, etc.) so hp --init can never silently drop something it has no
        # idea exists — only the keys build_config() explicitly produces get
        # regenerated; everything else passes through untouched.
        for key, value in existing.items():
            config_dict.setdefault(key, value)

        save_config(config_dict, start_from)
        show_summary(config_dict)
        router_step(config_dict)

        result = what_now_menu()
        if result == "rerun":
            print("\n" * 2)
            continue
        break


if __name__ == "__main__":
    try:
        run_wizard()
    except KeyboardInterrupt:
        print("\n\nSetup cancelled. No changes written.")
        sys.exit(1)

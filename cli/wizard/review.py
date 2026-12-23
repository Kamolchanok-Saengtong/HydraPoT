"""After the questions: the summary, the review-and-edit screen, and the what-now menu."""

import os

from .build import build_config
from .models import _download_model, _is_cached, _resolve_gguf_file, _scan_cached_models
from .os_choice import _edit_os, _image_os, kernel_for
from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .ui import GoBack, _choice, _confirm, _print, _prompt, console


def show_summary(config_dict: dict):
    """Print a summary of the config that was saved."""
    hp    = config_dict["honeypot"]
    cw    = config_dict["agents"]["cowrie"]
    od    = config_dict["agents"]["on_device"]
    cl    = config_dict["agents"]["cloud"]

    print()
    _print("✓ Configuration saved to ./config.yaml\n", style="bold green")

    # What is still missing before `hp --run` will start, said once, here.
    try:
        from cli import preflight
        from core.config_loader import load_config
        todo = preflight.problems(load_config())
    except Exception:
        todo = []
    if todo:
        _print("Before you can run it:", style="bold yellow")
        for item in todo:
            _print("  ✗ " + item.replace("\n", "\n    "), style="yellow")
        print()

    if console:
        table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        table.add_column("Key", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Hostname",   hp["hostname"])
        table.add_row("OS",         hp["os"])
        table.add_row("Bind",       f"{hp['host']}:{hp['port']}")
        table.add_row("Cowrie",     f"{cw['host']}:{cw['port']}  ({cw['username']})")
        table.add_row("On-device",  od["model"] if od["enabled"] else "disabled")
        table.add_row("Cloud",      f"{cl['provider']} / {cl['model']}" if cl["enabled"] else "disabled")

        console.print(Panel(table, title="[bold]Config Summary[/bold]",
                            border_style="green", width=60))
    else:
        print(f"  Hostname:   {hp['hostname']}")
        print(f"  OS:         {hp['os']}")
        print(f"  Bind:       {hp['host']}:{hp['port']}")
        print(f"  Cowrie:     {cw['host']}:{cw['port']}  ({cw['username']})")
        print(f"  On-device:  {od['model'] if od['enabled'] else 'disabled'}")
        print(f"  Cloud:      {cl['provider']} / {cl['model']}" if cl['enabled'] else "  Cloud:      disabled")

    print()


def router_step(config_dict: dict) -> None:
    """V2 routes with a trained Honey Router, so setup ends where `hp --router`
    starts: status, training, the omega sweep and approval."""
    if config_dict.get("routing", {}).get("mode", "smart_router") != "smart_router":
        return
    try:
        from honeyrouter import cli as router_cli
        st = router_cli.status()
    except ImportError as exc:
        _print(f"Honey Router needs its training packages ({exc.name}); "
               f"install them, then run `hp --router`.\n", style="yellow")
        return
    # Weights on disk -> go to the omega list; missing -> train first.
    if not st["missing"]:
        router_cli._interactive(start="review")
        return
    router_cli.print_status()
    if _confirm("The router is not trained yet. Train it now?", default=True):
        router_cli._interactive(start="train")
    else:
        _print("Skipped. Run `hp --router` before `hp --run`.\n", style="yellow")


def what_now_menu():
    """Post-setup menu: run, dashboard, edit again, or quit."""
    while True:
        if console:
            menu = Text()
            menu.append("  1) ", style="bold")
            menu.append("Run honeypot\n")
            menu.append("  2) ", style="bold")
            menu.append("Open dashboard\n")
            menu.append("  3) ", style="bold")
            menu.append("Edit config again\n")
            menu.append("  q) ", style="bold")
            menu.append("Quit\n")
            console.print(Panel(menu, title="[bold]What now?[/bold]",
                                border_style="yellow", width=40))
        else:
            print("─── What now? ──────────────────")
            print("  1) Run honeypot")
            print("  2) Open dashboard")
            print("  3) Edit config again")
            print("  q) Quit")
            print("────────────────────────────────")

        choice = input("  > ").strip().lower()

        if choice == "1":
            from cli import preflight
            from core.config_loader import load_config
            blockers = preflight.problems(load_config())
            if blockers:
                _print("\nNot ready to run yet:\n", style="bold yellow")
                for b in blockers:
                    _print("  ✗ " + b.replace("\n", "\n    "), style="yellow")
                _print("", style="")
                continue
            _print("\nStarting honeypot...\n", style="bold green")
            try:
                import main
                main.main()
            except KeyboardInterrupt:
                _print("\nHoneypot stopped.", style="yellow")
            return

        elif choice == "2":
            _print("\nOpening dashboard...\n", style="bold green")
            try:
                # Goes through hp's own server rather than a Dash app object:
                # the dashboard is Dash mounted UNDER FastAPI (api.api_server:api),
                # so running dash_app.run() directly would serve the UI without
                # /api/* or /ws/events. This used to import a root-level
                # dashboard.py that no longer exists, and ModuleNotFoundError
                # is not KeyboardInterrupt -- picking option 2 crashed the
                # wizard outright.
                from cli.hp import _serve_dashboard
                _serve_dashboard("127.0.0.1", 8050, False)
            except KeyboardInterrupt:
                _print("\nDashboard closed.", style="yellow")
            return

        elif choice == "3":
            return "rerun"

        elif choice in ("q", "quit", "exit"):
            _print("\nGoodbye! Run `hp --run` when you're ready.\n", style="dim")
            return

        else:
            _print("  Invalid choice. Pick 1, 2, 3, or q.", style="red")


def review_and_edit(config: dict) -> dict:
    """Show the config, let the user edit any field, then return the final dict."""
    while True:
        hp = config["honeypot"]
        cw = config["agents"]["cowrie"]
        od = config["agents"]["on_device"]
        cl = config["agents"]["cloud"]

        # build the editable list. each entry: (label, current_value, edit_fn)
        items = [
            ("Hostname",            hp["hostname"],
                lambda c: c["honeypot"].update({"hostname": _prompt("New hostname", c["honeypot"]["hostname"])})),
            ("OS",                  hp["os"],
                lambda c: _edit_os_row(c)),
            ("Bind address",        f"{hp['host']}:{hp['port']}",
                lambda c: _edit_bind(c)),
            ("Cowrie host:port",    f"{cw['host']}:{cw['port']}",
                lambda c: _edit_cowrie_addr(c)),
            ("Cowrie credentials",  f"{cw['username']} / {cw['password']}",
                lambda c: _edit_cowrie_creds(c)),
            ("On-device model",     od["model"] if od["enabled"] else "disabled",
                lambda c: _edit_ondevice_model(c)),
            ("On-device quant",     od["quantization"] if od["enabled"] else "—",
                lambda c: _edit_ondevice_quant(c)),
            ("On-device temp",      str(od["temperature"]) if od["enabled"] else "—",
                lambda c: c["agents"]["on_device"].update(
                    {"temperature": float(_prompt("Temperature", str(c["agents"]["on_device"]["temperature"])))})),
            ("On-device max_tok",   str(od["max_tokens"]) if od["enabled"] else "—",
                lambda c: c["agents"]["on_device"].update(
                    {"max_tokens": int(_prompt("Max tokens", str(c["agents"]["on_device"]["max_tokens"])))})),
            ("Cloud LLM",           f"{cl['provider']} / {cl['model']}" if cl["enabled"] else "disabled",
                lambda c: _edit_cloud(c)),
            ("Cloud base_url",      cl.get("base_url", "(default)") if cl["enabled"] else "—",
                lambda c: c["agents"]["cloud"].update(
                    {"base_url": _prompt("Cloud base URL (blank = provider default)",
                        c["agents"]["cloud"].get("base_url", ""))})),
            ("Cloud temperature",   str(cl["temperature"]) if cl["enabled"] else "—",
                lambda c: c["agents"]["cloud"].update(
                    {"temperature": float(_prompt("Cloud temperature",
                        str(c["agents"]["cloud"]["temperature"])))})),
            ("Cloud max_tokens",    str(cl["max_tokens"]) if cl["enabled"] else "—",
                lambda c: c["agents"]["cloud"].update(
                    {"max_tokens": int(_prompt("Cloud max tokens",
                        str(c["agents"]["cloud"]["max_tokens"])))})),
        ]

        # render
        if console:
            table = Table(box=box.SIMPLE, show_header=True, padding=(0, 2))
            table.add_column("#",     style="bold cyan", width=3)
            table.add_column("Setting", style="white")
            table.add_column("Value", style="yellow")
            for i, (label, value, _) in enumerate(items, 1):
                table.add_row(str(i), label, str(value))
            console.print(Panel(table, title="[bold]Review Configuration[/bold]",
                                border_style="cyan", width=70))
            # show plugin summary
            plugin_dir = "plugins/rules"
            if os.path.isdir(plugin_dir):
                rule_files = [f for f in os.listdir(plugin_dir) if f.endswith((".yaml", ".yml"))]
                if rule_files:
                    names = [f.replace(".yaml", "").replace(".yml", "").replace("_", " ") for f in rule_files]
                    _print(f"  📦 Plugins: {len(rule_files)} rule(s) loaded ({', '.join(names)})", style="dim")
            # Same directory the loader reads, imported rather than retyped —
            # a second copy of this path is how the two drift apart.
            from plugins.plugin_loader import EXPORT_CONFIG_DIR as export_dir
            if os.path.isdir(export_dir):
                export_files = [f for f in os.listdir(export_dir) if f.endswith((".yaml", ".yml"))]
                if export_files:
                    _print(f"  📤 Exporters: {len(export_files)} configured (edit in threat_intel/export/)", style="dim")

            _print("  Type a number to edit, or 's' to save and continue.\n", style="dim")
        else:
            print("\n── Review Configuration ──")
            for i, (label, value, _) in enumerate(items, 1):
                print(f"  {i:>2}) {label:<22} {value}")
            print("\n  Type a number to edit, or 's' to save and continue.\n")

        choice = input("  > ").strip().lower()

        if choice in ("s", "save", ""):
            return config

        try:
            idx = int(choice)
            if 1 <= idx <= len(items):
                _, _, edit_fn = items[idx - 1]

                # ── NEW: catch GoBack so it cancels just this edit ───────
                try:
                    edit_fn(config)
                except GoBack:
                    _print("  ← Edit cancelled.", style="dim")
                    continue   # back to the review screen

                # also re-run build_config to make sure routing/etc stays
                # consistent — PRESERVING system_state/logging/fallback/
                # static_commands/base_tools from the in-progress config.
                config = build_config(
                    honeypot   = {**config["honeypot"]},
                    deployment = {"host": config["honeypot"]["host"]},
                    cowrie     = config["agents"]["cowrie"],
                    on_device  = config["agents"]["on_device"],
                    cloud      = config["agents"]["cloud"],
                    existing_system_state    = config.get("system_state"),
                    existing_logging          = config.get("logging"),
                    existing_fallback         = config.get("routing", {}).get("fallback"),
                    existing_static_commands  = config.get("static_commands"),
                    existing_fi_routing       = config.get("routing", {}).get("fi_routing"),
                )
                continue
        except ValueError:
            pass

        _print("  Invalid choice. Type a number or 's'.", style="red")


def _edit_os_row(c: dict) -> None:
    hp = c["honeypot"]
    if _image_os():
        _print("  The OS comes from the stock image (plugins/snapshot); "
               "take a new snapshot to change it.", style="yellow")
        return
    chosen = _edit_os(hp["os"])
    hp.update({"os": chosen, **kernel_for(chosen, hp)})


def _edit_bind(c: dict):
    deploy_choices = [
        ("Localhost (127.0.0.1)", "(safest)"),
        ("LAN (0.0.0.0)",         "(network-exposed)"),
        ("Custom IP",             ""),
    ]
    idx = _choice("Bind address", deploy_choices, default=1)
    if idx == 1:
        c["honeypot"]["host"] = "127.0.0.1"
    elif idx == 2:
        c["honeypot"]["host"] = "0.0.0.0"
    else:
        c["honeypot"]["host"] = _prompt("Custom IP", c["honeypot"]["host"])
    c["honeypot"]["port"] = int(_prompt("Honeypot port", str(c["honeypot"]["port"])))


def _edit_cowrie_addr(c: dict):
    c["agents"]["cowrie"]["host"] = _prompt("Cowrie host", c["agents"]["cowrie"]["host"])
    c["agents"]["cowrie"]["port"] = int(_prompt("Cowrie port", str(c["agents"]["cowrie"]["port"])))


def _edit_cowrie_creds(c: dict):
    c["agents"]["cowrie"]["username"] = _prompt("Cowrie username", c["agents"]["cowrie"]["username"])
    c["agents"]["cowrie"]["password"] = _prompt("Cowrie password", c["agents"]["cowrie"]["password"])


def _edit_ondevice_model(c: dict):
    cached = _scan_cached_models()
    model_choices = [(m, "(cached ✓)") for m in cached]
    model_choices.append(("Custom", "(enter HuggingFace name)"))
    model_choices.append(("Disable", ""))

    custom_idx  = len(cached) + 1
    disable_idx = len(cached) + 2

    idx = _choice("On-device model", model_choices, default=1)
    od  = c["agents"]["on_device"]

    if idx == disable_idx:
        od["enabled"]   = False
        od["gguf_file"] = ""
    elif idx == custom_idx:
        od["enabled"] = True
        while True:
            model = _prompt("HuggingFace model", od.get("model", ""))
            if _is_cached(model):
                _print("  ✓ Already cached — no download needed.", style="green")
                od["model"] = model
                break
            else:
                _print("  Model not found in cache.", style="yellow")
                if _confirm(f"  Download {model} now?", default=True):
                    if _download_model(model):
                        od["model"] = model
                        break
                    if not _confirm("  Try a different model name?", default=True):
                        raise GoBack()
                else:
                    if not _confirm("  Pick a different model?", default=True):
                        raise GoBack()
        od["gguf_file"] = _resolve_gguf_file(od["model"], od.get("gguf_file", ""))
    else:
        od["enabled"] = True
        od["model"]   = cached[idx - 1]
        od["gguf_file"] = _resolve_gguf_file(od["model"], od.get("gguf_file", ""))


def _edit_ondevice_quant(c: dict):
    quant_choices = [("4-bit", "(fastest)"), ("8-bit", "(balanced)"), ("None", "(full precision)")]
    quant_map = {1: "4bit", 2: "8bit", 3: "none"}
    idx = _choice("Quantization", quant_choices, default=1)
    c["agents"]["on_device"]["quantization"] = quant_map[idx]


def _edit_cloud(c: dict):
    cl = c["agents"]["cloud"]
    if not _confirm("Enable cloud LLM?", default=cl["enabled"]):
        cl["enabled"] = False
        return
    cl["enabled"]     = True
    cl["provider"]    = _prompt("Provider",     cl["provider"])
    cl["model"]       = _prompt("Model",        cl["model"])

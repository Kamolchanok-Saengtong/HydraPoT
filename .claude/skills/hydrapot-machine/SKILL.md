---
name: hydrapot-machine
description: Change the fake machine HydraPoT pretends to be — hostname, OS, kernel, hardware, GPUs, users, files, packages, network. Use when editing a host folder (config/machine/, config/local/machine/, config/examples/*), plugins/cowrie_fs.py or the image snapshot.
---

# Changing the fake machine

Everything an attacker sees about the machine is declared in a host folder:
`config/machine/` (the template), `config/local/machine/` (the operator's own, which
replaces it whole) or `config/examples/<name>/`. `machine.yaml` holds the sections
below; `files.yaml` holds `filesystem` (folders, decoy files with `source: decoys/<name>`
in the folder's own `decoys/`). An old single `config.yaml` keeps them all in one file.

| Section | Controls |
|---|---|
| `host` (`honeypot` in a single config.yaml) | hostname, OS, kernel, arch, SSH banner |
| `system_state.hardware` | CPU, memory, disks, GPUs (`nvidia-smi` comes from here) |
| `system_state.network` | interfaces, listeners (`ip`, `ss`, `netstat`) |
| `system_state.users` / `groups` / `shadow` | accounts and `/etc/shadow` |
| `system_state.versions` | `--version` answers for tools |
| `system_state.extra_packages` / `extra_tools` | what is installed beyond the stock image |

The OS name and stock files come from the real Docker image, read by
`plugins/image_snapshot.py` into `plugins/snapshot/` and applied by `core/snapshot.py`.

## After editing

`hp --run` notices the machine changed and rebuilds Cowrie's filesystem
(`plugins/cowrie_fs.py` → `plugins/cowrie/fs.pickle`). Then recreate Cowrie so it
serves the new files:

```bash
docker compose up -d --force-recreate cowrie
```

## Rules

- Declare it in the host folder; do not hardcode machine facts in Python.
- Nothing GPU-specific in code: a host without `hardware.gpus` has no `nvidia-smi`.
- Never read the real host's hardware or kernel to fill these in.
- Keep it consistent: a package you add should have its binary and version; a GPU you
  declare should appear in `nvidia-smi`, `lspci` and the processes using it.
- Use `hp --init` for a fresh config; it keeps comments when it saves.

"""Turn config.yaml into a Cowrie-only setup: no model, no API key, no GPU."""
from ruamel.yaml import YAML

yaml = YAML()
with open("config.yaml") as f:
    cfg = yaml.load(f)
cfg["agents"]["on_device"]["enabled"] = False
cfg["agents"]["cloud"]["enabled"] = False
cfg["routing"]["mode"] = "user_control"
cfg["routing"]["fi_routing"] = {i: "cowrie" for i in range(5)}
with open("config.yaml", "w") as f:
    yaml.dump(cfg, f)

"""A Cowrie-only setup: no model, no API key, no GPU.

Written as the operator's own config (config/local/hydrapot.yaml), which holds
only what differs from the template."""
import os

os.makedirs("config/local", exist_ok=True)
with open("config/local/hydrapot.yaml", "w") as f:
    f.write("""agents:
  cowrie: {enabled: true}
  on_device: {enabled: false}
  cloud: {enabled: false}
routing:
  mode: user_control
  fi_routing: {0: cowrie, 1: cowrie, 2: cowrie, 3: cowrie, 4: cowrie}
""")

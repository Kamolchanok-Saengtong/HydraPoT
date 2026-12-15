#!/usr/bin/env python3
"""Build plugins/apt_index_<suite>.txt.gz, the package list the fake `apt` answers from.

Source: Ubuntu's own archive indexes (the same Packages files a real `apt update`
downloads) for <suite>, <suite>-updates and <suite>-security. One line per package:

    name version pocket/component download_bytes installed_kb

so `apt install` can say "Unable to locate package" for a name the release does not have,
and print the real version and size for one it does. Run by hand when the persona's release changes:

    python3 tools/build_apt_index.py focal
"""
import gzip
import os
import subprocess
import sys
import urllib.request

ARCHIVE = "http://archive.ubuntu.com/ubuntu/dists"
COMPONENTS = ("main", "restricted", "universe", "multiverse")


def packages(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        text = gzip.decompress(r.read()).decode("utf-8", "replace")
    for block in text.split("\n\n"):
        f = {}
        for line in block.splitlines():
            if line and not line[0].isspace() and ":" in line:
                k, _, v = line.partition(":")
                if k in ("Package", "Version", "Size", "Installed-Size"):
                    f[k] = v.strip()
        if "Package" in f and "Version" in f:
            yield f


def newer(a, b):
    return subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0


def main(suite):
    best = {}
    for pocket in (suite, f"{suite}-updates", f"{suite}-security"):
        for comp in COMPONENTS:
            for f in packages(f"{ARCHIVE}/{pocket}/{comp}/binary-amd64/Packages.gz"):
                row = (f["Version"], f"{pocket}/{comp}", f.get("Size", "0"), f.get("Installed-Size", "0"))
                old = best.get(f["Package"])
                if old is None or (old[0] != row[0] and newer(row[0], old[0])):
                    best[f["Package"]] = row
        print(pocket, len(best), file=sys.stderr)
    out = os.path.join(os.path.dirname(__file__), os.pardir, "plugins", f"apt_index_{suite}.txt.gz")
    with gzip.open(out, "wt", encoding="utf-8", compresslevel=9) as fh:
        for name in sorted(best):
            fh.write(f"{name} {' '.join(best[name])}\n")
    print(f"wrote {os.path.normpath(out)}: {len(best)} packages", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "focal")

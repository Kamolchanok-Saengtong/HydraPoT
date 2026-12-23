"""Which OS the honeypot claims to be, and the kernel that goes with it."""


from .ui import _choice


# The kernel identity `uname` must report for each OS we offer to impersonate.
# Deliberately kept beside the OS list, in ONE structure, so the two can never
# drift apart. They used to be unrelated: the OS came from here while `uname`
# fell through to Cowrie and answered "Debian 3.2.68-1+deb7u1" no matter what
# was chosen — a 2013 Debian kernel on a box advertising Ubuntu 22.04.
# `uname -a` is one of the first commands an attacker runs.
OS_KERNELS = {
    "Ubuntu 12.04 LTS": ("3.2.0-29-generic",
                         "#46-Ubuntu SMP Fri Jul 27 17:03:23 UTC 2012", "x86_64"),
    "Ubuntu 22.04 LTS": ("5.15.0-91-generic",
                         "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", "x86_64"),
    "Debian 11":        ("5.10.0-26-amd64",
                         "#1 SMP Debian 5.10.197-1 (2023-09-29)", "x86_64"),
    "CentOS 7":         ("3.10.0-1160.el7.x86_64",
                         "#1 SMP Mon Oct 19 16:18:59 UTC 2020", "x86_64"),
}


def _image_os() -> str | None:
    """The OS of the shipped stock-image snapshot, which overrides honeypot.os at
    runtime (core/snapshot.apply). None when no snapshot has been taken."""
    from core import snapshot
    snap = snapshot.load()
    return snap.os_release().get("PRETTY_NAME") if snap else None


def default_os(hp: dict) -> str:
    return _image_os() or hp.get("os") or "Ubuntu 12.04 LTS"


def kernel_for(chosen_os: str, hp: dict) -> dict:
    """Kernel identity for the chosen OS, preserving a hand-edited override.

    If the operator kept the same OS and had already tuned these by hand, their
    values win — re-running `hp --init` must not silently revert a deliberate
    choice. Changing the OS re-derives them, because a kernel left over from the
    previous OS is exactly the mismatch this table exists to prevent.
    """
    kern, build, arch = OS_KERNELS.get(chosen_os, OS_KERNELS["Ubuntu 22.04 LTS"])
    if hp.get("os", chosen_os) == chosen_os:
        kern  = hp.get("kernel",       kern)
        build = hp.get("kernel_build", build)
        arch  = hp.get("arch",         arch)
    return {"kernel": kern, "kernel_build": build, "arch": arch}


def _edit_os(current: str, title: str = "Pick OS") -> str:
    os_choices = [
        ("Ubuntu 12.04 LTS", "(CVE-rich, attacker-attractive)"),
        ("Ubuntu 22.04 LTS", "(modern)"),
        ("Debian 11",        "(stable)"),
        ("CentOS 7",         "(enterprise)"),
    ]
    default = next((i for i, (l, _) in enumerate(os_choices, 1) if l == current), 1)
    idx = _choice(title, os_choices, default=default)
    return os_choices[idx - 1][0]

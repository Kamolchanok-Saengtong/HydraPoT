"""plugins/: the fake machine's filesystem (cowrie_fs) and the OS identity read
from the Docker image (image_snapshot -> core.snapshot). No Docker needed: the
image is a tar built here."""
import datetime as dt
import io
import os
import pickle
import tarfile
from types import SimpleNamespace

import pytest


def _utc(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).replace(tzinfo=None)

from core import snapshot as snap_mod
from plugins import cowrie_fs as fs
from plugins import image_snapshot

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_TREE = os.path.join(ROOT, "plugins", "cowrie", "base", "fs.pickle")


def _root():
    return ["", fs.T_DIR, 0, 0, 4096, 0o040755, 0, [], None, None]


# ── fs.pickle ────────────────────────────────────────────────────────────────

def test_loading_fs_pickle_cannot_run_code(tmp_path):
    """fs.pickle is data; a pickle that imports a class must be refused, not run."""
    evil = tmp_path / "fs.pickle"
    evil.write_bytes(pickle.dumps(SimpleNamespace(x=1)))
    with pytest.raises(pickle.UnpicklingError, match="blocked class"):
        fs.load_tree(str(evil))


def test_the_stock_tree_is_a_whole_filesystem():
    tree = fs.load_tree(BASE_TREE)
    assert tree[fs.A_TYPE] == fs.T_DIR
    for top in ("bin", "etc", "usr", "root", "tmp", "var"):
        assert fs._child(tree, top) is not None, top
    files, dirs = fs.count(tree)
    assert files > 500 and dirs > 100          # `ls /usr/bin` with five files is a tell


def test_a_declared_dir_gets_its_attributes_and_its_parents_do_not():
    root = _root()
    ensure = fs.ensure_dir(root, "/var/www/portal", {"uid": 33, "gid": 33, "perms": "750",
                                                     "mtime": "2026-08-14 22:41"})
    var = fs._child(root, "var")
    www = fs._child(var, "www")
    assert (www[fs.A_UID], www[fs.A_MODE]) == (0, 0o040755)      # not handed to www-data
    assert (ensure[fs.A_UID], ensure[fs.A_GID], ensure[fs.A_MODE]) == (33, 33, 0o040750)
    assert _utc(ensure[fs.A_CTIME]) == dt.datetime(2026, 8, 14, 22, 41)


def test_a_file_takes_its_declared_size_not_its_real_one():
    root = _root()
    assert fs.add_file(root, "/root/backup.sql", {"size": 4_800_000_000}) == "added"
    node = fs._child(fs._child(root, "root"), "backup.sql")
    assert node[fs.A_SIZE] == 4_800_000_000 and node[fs.A_CONTENTS] is None
    assert node[fs.A_MODE] == 0o100644


def test_adding_a_file_again_replaces_it():
    root = _root()
    fs.add_file(root, "/etc/motd", {"content": "old"})
    assert fs.add_file(root, "/etc/motd", {"content": "hello\n", "perms": "600"}) == "replaced"
    etc = fs._child(root, "etc")
    assert len(etc[fs.A_CONTENTS]) == 1
    node = etc[fs.A_CONTENTS][0]
    assert (node[fs.A_CONTENTS], node[fs.A_SIZE], node[fs.A_MODE]) == (b"hello\n", 6, 0o100600)


def test_remove_says_whether_anything_was_there():
    root = _root()
    fs.add_file(root, "/opt/a/b.txt", {})
    assert fs.remove(root, "/opt/a/b.txt") is True
    assert fs.remove(root, "/opt/a/b.txt") is False
    assert fs.remove(root, "/no/such/path") is False


@pytest.mark.parametrize("value,expected", [
    ("2026-08-14 22:41:05", dt.datetime(2026, 8, 14, 22, 41, 5)),
    ("2026-08-14 22:41", dt.datetime(2026, 8, 14, 22, 41)),
    ("2026-08-14", dt.datetime(2026, 8, 14)),
    (1786000000, _utc(1786000000)),
])
def test_mtime_formats(value, expected):
    assert _utc(fs._mtime(value)) == expected


def test_a_bad_mtime_stops_the_build_with_its_value():
    with pytest.raises(SystemExit, match="14/08/2026"):
        fs._mtime("14/08/2026")


# ── identity ─────────────────────────────────────────────────────────────────

def _cfg(**hp):
    base = dict(hostname="web-01", kernel="5.4.0-216-generic",
                kernel_build="#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025", arch="x86_64")
    base.update(hp)
    return SimpleNamespace(honeypot=SimpleNamespace(**base),
                           system_state={"versions": {"gcc": "gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2)"}})


def test_proc_version_is_the_declared_kernel_and_the_gcc_the_shell_reports():
    line = fs.proc_version(_cfg())
    assert line.startswith("Linux version 5.4.0-216-generic (buildd@lcy02-amd64-")
    assert "(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2), GNU ld" in line
    assert line.rstrip().endswith("#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025")
    assert fs.proc_version(_cfg()) == line                         # same every build


def test_cowrie_and_the_shell_get_one_identity(tmp_path):
    """`uname -a | cat` (Cowrie) and `cat /proc/version` must describe one machine."""
    snap = _snapshot(tmp_path)
    out = fs.build_persona(_cfg(), snap)
    env = out["cowrie.env"]
    assert "COWRIE_HONEYPOT_HOSTNAME=web-01" in env
    assert "COWRIE_SHELL_KERNEL_VERSION=5.4.0-216-generic" in env
    assert out[os.path.join("honeyfs", "proc", "version")] == fs.proc_version(_cfg())
    assert out[os.path.join("honeyfs", "etc", "os-release")] == OS_RELEASE


def test_the_committed_identity_matches_config():
    """The checked-in plugins/cowrie files were generated from the checked-in config."""
    from core.config_loader import load_config
    cfg = load_config()
    with open(os.path.join(ROOT, "plugins", "cowrie", "cowrie.env")) as fh:
        env = fh.read()
    assert f"COWRIE_HONEYPOT_HOSTNAME={cfg.honeypot.hostname}" in env
    assert f"COWRIE_SHELL_KERNEL_VERSION={cfg.honeypot.kernel}" in env


# ── the image snapshot ───────────────────────────────────────────────────────

OS_RELEASE = 'NAME="Ubuntu"\nVERSION="20.04.6 LTS (Focal Fossa)"\nPRETTY_NAME="Ubuntu 20.04.6 LTS"\nID=ubuntu\n'
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")
GROUP = "root:x:0:\nwww-data:x:33:\nsudo:x:27:\n"


def _image_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        def add(name, data=None, kind=tarfile.REGTYPE, mode=0o644, target=""):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.mtime, info.linkname = kind, mode, 1700000000, target
            info.size = len(data) if data else 0
            tar.addfile(info, io.BytesIO(data) if data else None)
        add("etc", kind=tarfile.DIRTYPE, mode=0o755)
        add("usr/lib/os-release", OS_RELEASE.encode())
        add("etc/os-release", kind=tarfile.SYMTYPE, target="../usr/lib/os-release")
        add("etc/passwd", PASSWD.encode())
        add("etc/group", GROUP.encode())
        add("etc/shadow", b"root:*:19000:0:99999:7:::\n", mode=0o640)
    return buf.getvalue()


def _fake_docker(image, script, text=True, timeout=300):
    if script.startswith("tar "):
        return _image_tar()
    if script.startswith("dpkg-query"):
        return (b"ii \tbash\t5.0-6ubuntu1.2\tamd64\tGNU Bourne Again SHell\n"
                b"rc \told-thing\t1.0\tamd64\tremoved, config left\n")
    if script.startswith("compgen -b"):
        return "cd\necho\n"
    if script.startswith("compgen"):
        return ""
    return "BASH_VERSION=5.0.17(1)-release\n"


def _snapshot(tmp_path):
    out = str(tmp_path / "snapshot")
    image_snapshot._run, real = _fake_docker, image_snapshot._run
    try:
        image_snapshot.snapshot("ubuntu:20.04", out)
    finally:
        image_snapshot._run = real
    snap_mod._cache.pop(out, None)
    return snap_mod.load(out)


def test_a_snapshot_reads_back_as_the_image(tmp_path):
    snap = _snapshot(tmp_path)
    assert snap.image == "ubuntu:20.04"
    assert snap.meta("/etc/shadow")["mode"] == 0o640                  # the image's modes, kept
    assert snap.meta("/etc/os-release")["type"] == "link"
    assert snap.text("/etc/os-release") == OS_RELEASE                 # read through the link
    assert snap.os_release()["PRETTY_NAME"] == "Ubuntu 20.04.6 LTS"
    assert snap.users()["www-data"] == {"uid": 33, "gid": 33, "gecos": "www-data",
                                        "home": "/var/www", "shell": "/usr/sbin/nologin"}
    assert [p["name"] for p in snap.packages()] == ["bash"]           # removed ones are not installed


def test_a_missing_snapshot_is_none_not_an_error(tmp_path):
    assert snap_mod.load(str(tmp_path / "never-taken")) is None


def test_config_adds_to_the_image_and_keeps_its_own_kernel(tmp_path):
    snap = _snapshot(tmp_path)
    hp = SimpleNamespace(os="whatever config said", kernel="5.4.0-216-generic")
    state = {"users": {"deploy": {"uid": 1001, "gid": 1001, "groups": ["sudo"]},
                       "root": {"shell": "/bin/zsh"}},
             "groups": {"deploy": {"gid": 1001}}}
    snap_mod.apply(snap, hp, state)
    assert hp.os == "Ubuntu 20.04.6 LTS" and hp.kernel == "5.4.0-216-generic"
    assert set(state["users"]) == {"root", "www-data", "deploy"}
    assert state["users"]["root"]["shell"] == "/bin/zsh" and state["users"]["root"]["uid"] == 0
    assert "deploy" in state["groups"]["sudo"]["members"]             # one fact, both sides
    assert state["groups"]["deploy"]["gid"] == 1001


def test_machine_and_boot_ids_stay_fixed_per_machine():
    a = snap_mod.machine_id("ubuntu:20.04", "web-01")
    assert a == snap_mod.machine_id("ubuntu:20.04", "web-01") and len(a) == 32
    assert a != snap_mod.machine_id("ubuntu:20.04", "web-02")
    assert snap_mod.boot_id("ubuntu:20.04", "web-01") != a


def test_the_boot_time_is_the_same_at_every_login_and_never_in_the_future():
    boot = snap_mod.boot_id("ubuntu:20.04", "web-01")
    now = dt.datetime(2026, 3, 1, 12, 0, tzinfo=dt.timezone.utc)
    first = snap_mod.boot_datetime("Feb20", boot, now)
    assert first == snap_mod.boot_datetime("Feb20", boot, now)
    assert first.date() == dt.date(2026, 2, 20)
    # a START later in the year than today was last year
    assert snap_mod.boot_datetime("Dec30", boot, now).year == 2025

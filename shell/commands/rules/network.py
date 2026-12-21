"""
shell/commands/rules/network.py -- Interfaces and sockets: ifconfig, ip, hostname, netstat, ss.

A mixin of RuleCore (shell/commands/rulecore.py): `self` is the RuleCore, so
every helper and the session state it holds are available here.
"""
from shell.machine import network


class NetworkRules:

    # ── the network ────────────────────────────────────────────────────────

    def _local_ip(self):
        return self.reg.session("local_ip") if self.net else None

    def _counters(self):
        pk = lambda k, lo, hi: self.reg.prf(k, "net", lo, hi)
        rx, tx = pk("rx", 6_000_000, 60_000_000), pk("tx", 4_000_000, 40_000_000)
        return {"rx_packets": rx, "rx_bytes": rx * pk("rxs", 780, 1150),
                "tx_packets": tx, "tx_bytes": tx * pk("txs", 520, 900),
                "lo": pk("lo", 150_000, 900_000)}

    def _cmd_ifconfig(self, argv):
        if not self._has("ifconfig"):
            return False, None
        ip = self._local_ip()
        out = network.ifconfig(self.net, ip, self._counters(), argv) if ip else None
        return (True, out) if out else (False, None)

    def _cmd_ip(self, argv):
        if not self._has("ip"):
            return False, None
        ip = self._local_ip()
        out = network.ip_command(self.net, ip, argv) if ip else None
        return (True, out) if out is not None else (False, None)

    def _cmd_hostname(self, argv):
        if not self._has("hostname"):
            return False, None
        ip = self._local_ip() or ""
        out = network.hostname_command(self.hostname, ip, argv)
        if out is None or (argv[1:] == ["-I"] and not ip):
            return False, None
        return True, out

    def _sockets(self):
        pids = {}
        for l in self.net["listeners"]:
            hit = next((p["PID"] for p in self.processes if l["process"] in p["COMMAND"]), None)
            if hit is not None:
                pids[l["process"]] = hit
        sshd = self.reg.session("sshd_pid")
        conn = ({"pid": sshd, "peer": f"{self.reg.session('ip')}:{self.reg.session('port')}"}
                if sshd is not None else None)
        return pids, conn

    def _cmd_netstat(self, argv):
        if not self._has("netstat"):
            return False, None
        ip = self._local_ip()
        if not ip:
            return False, None
        pids, conn = self._sockets()
        out = network.netstat(self.net, ip, pids, conn, argv)
        return (True, out) if out else (False, None)

    def _cmd_ss(self, argv):
        if not self._has("ss"):
            return False, None
        ip = self._local_ip()
        if not ip:
            return False, None
        pids, conn = self._sockets()
        out = network.ss(self.net, ip, pids, conn, argv)
        return (True, out) if out else (False, None)

"""Брандмауэр бэкенді: iptables, nftables немесе dry-run. Shell қолданылмайды, IP тексеріледі."""
import ipaddress
import os
import subprocess
from collections import deque

CH, CH_LIM, CH_EMG = "DDOSGUARD", "DDOSGUARD_LIMIT", "DDOSGUARD_EMERG"


def valid_ip(ip):
    try:
        return ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


class Firewall:
    def __init__(self, backend="dryrun", apply=False, log=None):
        if backend not in ("dryrun", "iptables", "nft"):
            raise ValueError("backend: dryrun | iptables | nft")
        self.backend = backend
        self.real = backend != "dryrun" and apply
        if self.real and hasattr(os, "geteuid") and os.geteuid() != 0:
            raise PermissionError("Брандмауэр ережелерін өзгерту үшін root құқығы қажет")
        self.history = deque(maxlen=200)          # орындалған (немесе жоспарланған) командалар
        self.log = log or (lambda *a, **k: None)

    # --- командаларды орындау
    def run(self, cmd):
        text = " ".join(cmd)
        self.history.append(("RUN" if self.real else "DRY") + ": " + text)
        if not self.real:
            return 0
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            self.log("ERROR", "firewall", f"{text}: {e}")
            return 1
        if r.returncode != 0:
            self.log("DEBUG", "firewall", f"{text} -> {r.returncode}: {r.stderr.strip()[:120]}")
        return r.returncode

    # --- iptables ережелері (сыртқы тізім: -A / -D / -F үшін ортақ сипаттама)
    def _ipt_limit_rules(self, cfg):
        return [
            ["-p", "tcp", "--syn", "-m", "hashlimit", "--hashlimit-name", "ddg_syn", "--hashlimit-mode", "srcip",
             "--hashlimit-above", f"{cfg.syn_per_ip}/second", "--hashlimit-burst", str(cfg.syn_per_ip * 2), "-j", "DROP"],
            ["-p", "udp", "-m", "hashlimit", "--hashlimit-name", "ddg_udp", "--hashlimit-mode", "srcip",
             "--hashlimit-above", f"{cfg.udp_per_ip}/second", "--hashlimit-burst", str(cfg.udp_per_ip * 2), "-j", "DROP"],
            ["-p", "icmp", "--icmp-type", "echo-request", "-m", "hashlimit", "--hashlimit-name", "ddg_icmp",
             "--hashlimit-mode", "srcip", "--hashlimit-above", f"{cfg.icmp_per_ip}/second",
             "--hashlimit-burst", str(cfg.icmp_per_ip * 2), "-j", "DROP"],
            ["-p", "tcp", "--syn", "-m", "connlimit", "--connlimit-above", str(cfg.conn_per_ip),
             "--connlimit-mask", "32", "-j", "REJECT", "--reject-with", "tcp-reset"],
        ]

    def _ipt_emerg_rules(self, cfg):
        cap = str(cfg.global_syn_cap)
        return [["-p", "tcp", "--syn", "-m", "limit", "--limit", f"{cap}/second", "--limit-burst", cap, "-j", "RETURN"],
                ["-p", "tcp", "--syn", "-j", "DROP"]]

    # --- ортақ интерфейс
    def setup(self):
        if self.backend == "nft":
            for c in (["add", "table", "inet", "ddosguard"],
                      ["add", "chain", "inet", "ddosguard", "input", "{ type filter hook input priority -10 ; policy accept ; }"],
                      ["add", "set", "inet", "ddosguard", "blocked", "{ type ipv4_addr ; flags timeout ; }"],
                      ["add", "chain", "inet", "ddosguard", "limits"], ["add", "chain", "inet", "ddosguard", "emergency"],
                      ["add", "rule", "inet", "ddosguard", "input", "ip saddr @blocked drop"],
                      ["add", "rule", "inet", "ddosguard", "input", "jump emergency"],
                      ["add", "rule", "inet", "ddosguard", "input", "jump limits"]):
                self.run(["nft"] + c)
        else:
            for ch in (CH, CH_LIM, CH_EMG):
                self.run(["iptables", "-N", ch])
            self.run(["iptables", "-A", CH, "-j", CH_EMG]); self.run(["iptables", "-A", CH, "-j", CH_LIM])
            if self.run(["iptables", "-C", "INPUT", "-j", CH]) != 0:
                self.run(["iptables", "-I", "INPUT", "1", "-j", CH])

    def block(self, ip, ttl):
        if not valid_ip(ip):
            return False
        if self.backend == "nft":
            self.run(["nft", "add", "element", "inet", "ddosguard", "blocked", "{ %s timeout %ds }" % (ip, ttl)])
        else:
            self.run(["iptables", "-I", CH, "1", "-s", ip, "-j", "DROP"])
        return True

    def unblock(self, ip):
        if not valid_ip(ip):
            return False
        if self.backend == "nft":
            self.run(["nft", "delete", "element", "inet", "ddosguard", "blocked", "{ %s }" % ip])
        else:
            self.run(["iptables", "-D", CH, "-s", ip, "-j", "DROP"])
        return True

    def apply_limits(self, cfg):
        if self.backend == "nft":
            for proto, name, rate in (("tcp flags & (syn|ack) == syn", "ddg_syn", cfg.syn_per_ip),
                                      ("meta l4proto udp", "ddg_udp", cfg.udp_per_ip),
                                      ("icmp type echo-request", "ddg_icmp", cfg.icmp_per_ip)):
                self.run(["nft", "add", "rule", "inet", "ddosguard", "limits",
                          f"{proto} meter {name} {{ ip saddr limit rate over {rate}/second burst {rate * 2} packets }} drop"])
        else:
            for r in self._ipt_limit_rules(cfg):
                self.run(["iptables", "-A", CH_LIM] + r)

    def remove_limits(self):
        self.run(["nft", "flush", "chain", "inet", "ddosguard", "limits"] if self.backend == "nft"
                 else ["iptables", "-F", CH_LIM])

    def enable_emergency(self, cfg):
        if self.backend == "nft":
            self.run(["nft", "add", "rule", "inet", "ddosguard", "emergency",
                      f"tcp flags & (syn|ack) == syn limit rate over {cfg.global_syn_cap}/second drop"])
        else:
            for r in self._ipt_emerg_rules(cfg):
                self.run(["iptables", "-A", CH_EMG] + r)

    def disable_emergency(self):
        self.run(["nft", "flush", "chain", "inet", "ddosguard", "emergency"] if self.backend == "nft"
                 else ["iptables", "-F", CH_EMG])

    def cleanup(self):
        if self.backend == "nft":
            self.run(["nft", "delete", "table", "inet", "ddosguard"])
            return
        self.run(["iptables", "-D", "INPUT", "-j", CH])
        for ch in (CH, CH_LIM, CH_EMG):
            self.run(["iptables", "-F", ch])
        for ch in (CH, CH_LIM, CH_EMG):
            self.run(["iptables", "-X", ch])

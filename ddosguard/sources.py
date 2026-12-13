"""Трафик деректерінің көздері: модельдеуіш, /proc (Linux), AF_PACKET (Linux, root)."""
import random
import socket
import struct
import time
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Sample:
    t: float
    pkts: Counter = field(default_factory=Counter)    # IP -> пакет саны
    syn: Counter = field(default_factory=Counter)     # IP -> SYN пакет саны
    udp: Counter = field(default_factory=Counter)     # IP -> UDP пакет саны
    icmp: Counter = field(default_factory=Counter)    # IP -> ICMP пакет саны
    conns: Counter = field(default_factory=Counter)   # IP -> ашық қосылым саны
    total_pkts: int = 0                               # IP бойынша бөлінбеген жалпы пакет саны

    def total(self):
        return sum(self.pkts.values()) or self.total_pkts


# ---------------------------------------------------------------- модельдеуіш
SCENARIOS = ("normal", "syn_flood", "udp_flood", "icmp_flood", "http_flood", "distributed", "low_rate",
             "heavy_client", "flash_crowd")   # соңғы екеуі: заңды трафик (жалған бұғатты тексеру үшін)


class SimSource:
    """Синтетикалық трафик. Нақты желіге ештеңе жіберілмейді."""
    name = "sim"

    def __init__(self, scenario="normal", start=60, duration=60, seed=None, clients=80):
        self.rnd = random.Random(seed)
        self.clients = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(clients)]
        self.bots_http = [f"10.66.0.{i + 1}" for i in range(8)]
        self.bots_ddos = [f"10.77.{i // 250}.{i % 250 + 1}" for i in range(1500)]
        self.crowd = [f"10.55.{i // 250}.{i % 250 + 1}" for i in range(400)]
        self.scenario, self.start, self.end = scenario, start, start + duration
        self.attackers = set()

    def trigger(self, scenario, now_tick, duration=60):
        self.scenario, self.start, self.end = scenario, now_tick, now_tick + duration

    def _add(self, s, ip, pkts, syn=0, udp=0, icmp=0, conns=0):
        s.pkts[ip] += max(0, pkts); s.syn[ip] += max(0, syn); s.udp[ip] += max(0, udp)
        s.icmp[ip] += max(0, icmp); s.conns[ip] = max(s.conns[ip], conns)

    def sample(self, tick):
        r, s = self.rnd, Sample(t=tick)
        for ip in self.clients:                       # қалыпты пайдаланушылар
            if r.random() < 0.7:
                n = max(0, round(r.gauss(4, 2)))
                b = lambda p: sum(r.random() < p for _ in range(n))   # биномдық бөлу
                self._add(s, ip, n, syn=b(0.05), udp=b(0.08), icmp=b(0.03), conns=r.randint(1, 6))
        if self.start <= tick < self.end and self.scenario != "normal":
            sc = self.scenario
            if sc == "syn_flood":
                n = round(r.gauss(1500, 100)); self.attackers.add("10.9.9.9")
                self._add(s, "10.9.9.9", n, syn=n, conns=round(r.gauss(600, 50)))
            elif sc == "udp_flood":
                n = round(r.gauss(3000, 200)); self.attackers.add("10.9.9.10")
                self._add(s, "10.9.9.10", n, udp=n, conns=1)
            elif sc == "icmp_flood":
                n = round(r.gauss(800, 60)); self.attackers.add("10.9.9.11")
                self._add(s, "10.9.9.11", n, icmp=n, conns=1)
            elif sc == "http_flood":
                for ip in self.bots_http:
                    n = round(r.gauss(400, 40)); self.attackers.add(ip)
                    self._add(s, ip, n, syn=round(n * 0.1), conns=round(r.gauss(300, 30)))
            elif sc == "distributed":
                for ip in self.bots_ddos:
                    n = max(1, round(r.gauss(3, 1))); self.attackers.add(ip)
                    self._add(s, ip, n, syn=round(n * 0.7), conns=r.randint(1, 2))
            elif sc == "low_rate":
                self.attackers.add("10.9.9.12")
                self._add(s, "10.9.9.12", 40, syn=3, conns=80)
            elif sc == "heavy_client":                    # заңды, бірақ белсенді клиент (шабуылдаушы емес)
                self._add(s, "10.0.9.9", round(r.gauss(150, 10)), syn=5, conns=20)
            elif sc == "flash_crowd":                     # заңды трафиктің күрт өсуі (жаңа пайдаланушылар легі)
                for ip in self.crowd:
                    if r.random() < 0.8:
                        n = max(0, round(r.gauss(3, 1.2)))
                        b = lambda p: sum(r.random() < p for _ in range(n))
                        self._add(s, ip, n, syn=b(0.05), udp=b(0.08), icmp=b(0.03), conns=r.randint(1, 4))
        return s


# ---------------------------------------------------------------- /proc (Linux)
_STATE_SYN_RECV = "03"


def _hex_to_ip(h):
    if len(h) == 8:                                   # IPv4, little-endian
        return socket.inet_ntoa(struct.pack("<I", int(h, 16)))
    if h.startswith("0000000000000000FFFF0000"):      # IPv4-mapped IPv6
        return socket.inet_ntoa(struct.pack("<I", int(h[-8:], 16)))
    return None


class ProcSource:
    """/proc/net/tcp және /proc/net/dev оқиды: root қажет емес."""
    name = "proc"

    def __init__(self, interval=1.0, root="/proc"):
        self.interval, self.root, self._prev = interval, root, None

    def _dev_packets(self):
        total = 0
        with open(f"{self.root}/net/dev", encoding="ascii", errors="ignore") as f:
            for line in list(f)[2:]:
                name, data = line.split(":", 1)
                if name.strip() != "lo":
                    total += int(data.split()[1])        # rx_packets
        return total

    def sample(self, tick):
        s = Sample(t=tick)
        for fn in ("tcp", "tcp6"):
            try:
                with open(f"{self.root}/net/{fn}", encoding="ascii", errors="ignore") as f:
                    rows = list(f)[1:]
            except OSError:
                continue
            for row in rows:
                parts = row.split()
                if len(parts) < 4:
                    continue
                ip = _hex_to_ip(parts[2].split(":")[0])
                if not ip or ip in ("0.0.0.0", "127.0.0.1"):
                    continue
                s.conns[ip] += 1
                if parts[3] == _STATE_SYN_RECV:
                    s.syn[ip] += 1
        cur = self._dev_packets()
        s.total_pkts = max(0, cur - self._prev) if self._prev is not None else 0
        self._prev = cur
        return s


# ---------------------------------------------------------------- AF_PACKET (Linux, root)
class SniffSource:
    """Шикі пакет ұстау. Тек Linux-та және root құқығымен жұмыс істейді."""
    name = "sniff"

    def __init__(self, interval=1.0, iface=None):
        if not hasattr(socket, "AF_PACKET"):
            raise RuntimeError("AF_PACKET тек Linux жүйесінде бар")
        self.interval = interval
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        if iface:
            self.sock.bind((iface, 0))
        for opt in (socket.SO_RCVBUFFORCE if hasattr(socket, "SO_RCVBUFFORCE") else None, socket.SO_RCVBUF):
            if opt is None:
                continue
            try:                                          # үлкен буфер: жоғары қарқында пакет жоғалуын азайту
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 16 * 1024 * 1024); break
            except OSError:
                continue
        self.sock.settimeout(0.05)

    def sample(self, tick):
        s, end = Sample(t=tick), time.time() + self.interval
        while time.time() < end:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if addr[2] == 4 or len(data) < 34:            # PACKET_OUTGOING немесе тым қысқа
                continue
            if struct.unpack("!H", data[12:14])[0] != 0x0800:   # тек IPv4
                continue
            ip = data[14:]
            ihl, proto, src = (ip[0] & 0x0F) * 4, ip[9], socket.inet_ntoa(ip[12:16])
            s.pkts[src] += 1
            if proto == 6 and len(ip) >= ihl + 14:
                flags = ip[ihl + 13]
                if flags & 0x02 and not flags & 0x10:     # SYN бар, ACK жоқ
                    s.syn[src] += 1
            elif proto == 17:
                s.udp[src] += 1
            elif proto == 1:
                s.icmp[src] += 1
        return s

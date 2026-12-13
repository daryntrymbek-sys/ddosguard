"""Анықтау алгоритмі: IP бойынша шектер + жаһандық робасты z-көрсеткіш (медиана және MAD)."""
import math
from collections import Counter, deque
from statistics import median

KINDS = {
    "syn_flood": "SYN flood",
    "udp_flood": "UDP flood",
    "icmp_flood": "ICMP flood",
    "conn_flood": "Қосылымдар флуды",
    "high_rate": "Пакет жиілігінің артуы",
}


def entropy(counter):
    vals = [c for c in counter.values() if c > 0]
    n = sum(vals)
    return -sum(c / n * math.log2(c / n) for c in vals) if n else 0.0


class Detector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.win = deque(maxlen=cfg.window)         # соңғы қадамдар (IP бойынша есептеуге)
        self.hist = deque(maxlen=cfg.baseline)      # базалық деңгей: жалпы пакет/с
        self.hist_u = deque(maxlen=cfg.baseline)    # базалық деңгей: бірегей IP саны
        self.strikes = Counter()

    def reconfigure(self):
        """Терезе/базалық ұзындығы өзгергенде тарихты сақтап, deque-терді қайта құру."""
        self.win = deque(self.win, maxlen=self.cfg.window)
        self.hist = deque(self.hist, maxlen=self.cfg.baseline)
        self.hist_u = deque(self.hist_u, maxlen=self.cfg.baseline)

    def _ip_rates(self):
        w, n = self.win, len(self.win)
        tot = {k: Counter() for k in ("pkts", "syn", "udp", "icmp")}
        for s in w:
            for k in tot:
                tot[k].update(getattr(s, k))
        conns = w[-1].conns
        return {k: {ip: v / n for ip, v in c.items()} for k, c in tot.items()}, conns

    def update(self, s):
        cfg = self.cfg
        self.win.append(s)
        total = s.total()
        uniq = sum(1 for c in s.pkts.values() if c > 0) or len(s.conns)
        # --- жаһандық аномалия (робасты z-көрсеткіш)
        z, spike = 0.0, False
        if len(self.hist) >= 10:
            med = median(self.hist)
            mad = max(median(abs(x - med) for x in self.hist), 1.0)
            z = 0.6745 * (total - med) / mad
            spike = z > cfg.z_threshold and total >= max(cfg.min_pps, 1.5 * med)
        base_u = median(self.hist_u) if self.hist_u else 1
        if not spike:                                # шабуыл базалық деңгейді бұрмаламауы үшін
            self.hist.append(total); self.hist_u.append(uniq)
        # --- IP бойынша шектер
        rates, conns = self._ip_rates()
        suspects = {}
        limits = (("syn", cfg.syn_per_ip, "syn_flood"), ("udp", cfg.udp_per_ip, "udp_flood"),
                  ("icmp", cfg.icmp_per_ip, "icmp_flood"))
        for ip in set(rates["pkts"]) | set(conns):
            kind, rate = None, 0
            for k, lim, name in limits:
                if rates[k].get(ip, 0) > lim:
                    kind, rate = name, rates[k][ip]; break
            if not kind and conns.get(ip, 0) > cfg.conn_per_ip:
                kind, rate = "conn_flood", conns[ip]
            if not kind and rates["pkts"].get(ip, 0) > cfg.pps_per_ip:
                kind, rate = "high_rate", rates["pkts"][ip]
            if kind:
                suspects[ip] = {"ip": ip, "kind": kind, "rate": round(rate, 1)}
        for ip in list(self.strikes):
            if ip not in suspects:
                del self.strikes[ip]
        to_block = []
        for ip in suspects:
            self.strikes[ip] += 1
            if self.strikes[ip] >= cfg.strikes:
                to_block.append(suspects[ip])
        top5 = sum(c for _, c in s.pkts.most_common(5)) / total if total and s.pkts else 0
        distributed = spike and not suspects and uniq >= 3 * max(base_u, 1) and top5 < 0.2
        return {"total": total, "syn": sum(s.syn.values()), "unique": uniq,
                "entropy": round(entropy(s.pkts), 2), "z": round(z, 1), "spike": spike,
                "suspects": list(suspects.values()), "to_block": to_block, "distributed": distributed}

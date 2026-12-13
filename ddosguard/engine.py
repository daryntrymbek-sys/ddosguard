"""Басқарушы қозғалтқыш: деректер алу -> анықтау -> бұғаттау / шектеу -> журнал -> хабарландыру."""
import ipaddress
import threading
import time
from collections import Counter, deque

from . import __version__
from .detector import Detector, KINDS
from .firewall import Firewall, valid_ip
from .notify import Notifier
from .store import BlockStore, EventLog


class Engine:
    def __init__(self, cfg, source, firewall=None):
        self.cfg, self.source = cfg, source
        self.events = EventLog(cfg.data_dir, cfg.log_max_bytes, cfg.log_backups)
        self.blocks = BlockStore(cfg.data_dir)
        self.fw = firewall or Firewall(cfg.backend, apply=False, log=self.events.log)
        self.fw.log = self.events.log
        self.notifier = Notifier(cfg, self.events.log)
        self.det = Detector(cfg)
        self.tick, self.series, self.top = 0, deque(maxlen=600), []
        self.emergency, self.calm, self.dist_streak, self.attack_active = False, 0, 0, False
        self.limits_on = False
        self.block_events, self.emergency_events = [], []     # бағалау үшін: (қадам, ...)
        self.stats, self.last = Counter(), {}
        self.started = time.time()
        self.lock, self.running, self.thread = threading.RLock(), False, None
        self._nets = self._parse_nets()
        self.fw.setup()
        self.events.log("INFO", "start", f"Жүйе іске қосылды: дереккөз={source.name}, бэкенд={cfg.backend}, "
                        f"нақты режим={'иә' if self.fw.real else 'жоқ (dry-run)'}")

    # ---------- көмекші
    def _parse_nets(self):
        return [ipaddress.ip_network(x, strict=False) for x in self.cfg.whitelist]

    def protected(self, ip):
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self._nets) or (self.cfg.whitelist_private and a.is_private)

    def _block(self, ip, kind, reason, now, rate=0):
        if ip in self.blocks.items:
            return False
        if self.protected(ip):
            self.events.log("INFO", "whitelist", f"{ip} ақ тізімде, бұғатталмады", ip=ip)
            return False
        if len(self.blocks.items) >= self.cfg.max_blocks:
            self.events.log("ERROR", "limit", "Бұғат лимиті толды, IP бұғатталмады", ip=ip)
            return False
        if not self.fw.block(ip, self.cfg.block_ttl):
            return False
        self.blocks.add(ip, reason, kind, self.cfg.block_ttl, now)
        self.block_events.append((self.tick, ip, kind))
        self.stats["blocked"] += 1
        self.events.log("WARNING", "block", f"IP бұғатталды: {reason}", ip=ip, attack=kind, rate=rate)
        self.notifier.send("block", f"IP бұғатталды: {ip} ({reason})", ip, key="block:" + ip)
        return True

    def _unblock(self, ip, why):
        self.fw.unblock(ip)
        self.blocks.remove(ip)
        self.stats["unblocked"] += 1
        self.events.log("INFO", "unblock", f"IP бұғаты алынды: {why}", ip=ip)

    def manual_block(self, ip, reason="қолмен бұғатталды"):
        if not valid_ip(ip):
            return False, "IPv4 мекенжайы дұрыс емес"
        with self.lock:
            ok = self._block(ip, "manual", reason, time.time())
        return ok, "" if ok else "Бұғатталмады (ақ тізім, лимит немесе бұрыннан бұғатталған)"

    def manual_unblock(self, ip):
        with self.lock:
            if ip not in self.blocks.items:
                return False
            self._unblock(ip, "қолмен алынды")
        return True

    @staticmethod
    def _top(s, n=10):
        src = s.pkts if s.pkts else s.conns
        return [{"ip": ip, "pkts": s.pkts.get(ip, 0), "syn": s.syn.get(ip, 0), "udp": s.udp.get(ip, 0),
                 "icmp": s.icmp.get(ip, 0), "conns": s.conns.get(ip, 0)}
                for ip, c in src.most_common(n) if c > 0]

    def top_talkers(self):
        """Ең көп трафик жіберген көздер (бұғат белгісімен)."""
        with self.lock:
            return [dict(t, blocked=t["ip"] in self.blocks.items) for t in self.top]

    def _effects(self, s):
        """Модельдеуде брандмауэр әсерін имитациялау (нақты режимде брандмауэрдің өзі істейді)."""
        dropped = 0
        for ip in self.blocks.items:
            dropped += s.pkts.pop(ip, 0)
            for c in (s.syn, s.udp, s.icmp, s.conns):
                c.pop(ip, None)
        ratio = 1.0
        if self.emergency:
            tot = sum(s.syn.values())
            if tot > self.cfg.global_syn_cap:
                ratio = self.cfg.global_syn_cap / tot
                for ip, c in list(s.syn.items()):
                    keep = int(c * ratio)
                    s.pkts[ip] = max(0, s.pkts[ip] - (c - keep)); dropped += c - keep; s.syn[ip] = keep
        return dropped, ratio

    # ---------- негізгі қадам
    def step(self, s, now=None):
        now = time.time() if now is None else now
        cfg = self.cfg
        with self.lock:
            for ip, i in list(self.blocks.items.items()):
                if i["expires"] <= now:
                    self._unblock(ip, "бұғат мерзімі аяқталды")
            raw = s.total()
            self.top = self._top(s)                      # бұғатқа дейінгі көрініс (кім көп жібереді)
            dropped, ratio = (self._effects(s) if self.source.name == "sim" else (0, 1.0))
            r = self.det.update(s)
            if r["spike"] and not self.attack_active:
                self.attack_active = True
                msg = f"Трафик аномалиясы: {r['total']} пакет/с (z={r['z']}), бірегей IP: {r['unique']}"
                self.events.log("WARNING", "anomaly", msg)
                self.notifier.send("anomaly", msg)
            elif not r["spike"] and self.attack_active and not self.emergency:
                self.attack_active = False
                self.events.log("INFO", "anomaly", "Трафик қалыпты деңгейге оралды")
            for sp in r["to_block"]:
                self._block(sp["ip"], sp["kind"], f"{KINDS[sp['kind']]} ({sp['rate']}/с)", now, sp["rate"])
            self.dist_streak = self.dist_streak + 1 if r["distributed"] else (self.dist_streak if self.emergency else 0)
            if not self.emergency and self.dist_streak >= 2:
                self.emergency, self.calm = True, 0
                self.fw.enable_emergency(cfg)
                self.emergency_events.append(self.tick)
                msg = f"Таралған шабуыл: SYN жалпы шегі қосылды ({cfg.global_syn_cap}/с)"
                self.events.log("WARNING", "emergency", msg)
                self.notifier.send("emergency", msg)
            elif self.emergency:
                self.calm = 0 if r["spike"] else self.calm + 1
                if self.calm >= cfg.calm_ticks:
                    self.emergency, self.dist_streak, self.attack_active = False, 0, False
                    self.fw.disable_emergency()
                    self.events.log("INFO", "emergency", "Төтенше шектеу өшірілді, трафик қалыпты")
                    self.notifier.send("recovery", "Төтенше шектеу өшірілді, трафик қалыпты")
            self.last = r
            self.series.append({"tick": self.tick, "t": now, "raw": raw, "pps": r["total"], "syn": r["syn"],
                                "udp": sum(s.udp.values()), "icmp": sum(s.icmp.values()),
                                "unique": r["unique"], "z": r["z"], "spike": r["spike"], "dropped": dropped,
                                "syn_pass": round(ratio, 3), "blocked": len(self.blocks.items),
                                "emergency": self.emergency})
            self.tick += 1
            return r

    # ---------- жұмыс режимдері
    def run_offline(self, ticks):
        for t in range(ticks):
            self.step(self.source.sample(self.tick), now=float(self.tick))

    def _loop(self):
        while self.running:
            t0 = time.time()
            try:
                self.step(self.source.sample(self.tick))
            except Exception as e:                      # цикл құламауы үшін
                self.events.log("ERROR", "engine", f"Қате: {e}")
                time.sleep(1)
            if self.source.name != "sniff":
                time.sleep(max(0.0, self.cfg.interval - (time.time() - t0)))

    def start(self):
        if not self.running:
            self.running = True
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()
            self.events.log("INFO", "engine", "Бақылау басталды")

    def stop(self):
        if self.running:
            self.running = False
            self.events.log("INFO", "engine", "Бақылау тоқтатылды")

    def status(self):
        with self.lock:
            return {"running": self.running, "source": self.source.name, "backend": self.cfg.backend,
                    "real": self.fw.real, "tick": self.tick, "emergency": self.emergency,
                    "attack": self.attack_active, "blocked": len(self.blocks.items), "last": self.last,
                    "stats": dict(self.stats), "scenario": getattr(self.source, "scenario", None),
                    "limits_on": self.limits_on, "site": self.cfg.site_name, "version": __version__,
                    "uptime": int(time.time() - self.started), "notify": self.notifier.enabled(),
                    "interval": self.cfg.interval}

    def set_limits(self, on):
        with self.lock:
            if on and not self.limits_on:
                self.fw.apply_limits(self.cfg); self.limits_on = True
                self.events.log("INFO", "limits", "IP бойынша трафик шектеулері қосылды")
            elif not on and self.limits_on:
                self.fw.remove_limits(); self.limits_on = False
                self.events.log("INFO", "limits", "IP бойынша трафик шектеулері өшірілді")

    def update_config(self, data):
        """Баптауларды жұмыс кезінде өзгерту: валидация, қолдану, детекторды қайта құру, журналға жазу."""
        with self.lock:
            changed, errors = self.cfg.update(data)
            if errors:
                return [], errors
            if changed:
                self._nets = [ipaddress.ip_network(x, strict=False) for x in self.cfg.whitelist]
                self.det.reconfigure()
                self.events.log("INFO", "config", "Баптаулар өзгертілді: " + ", ".join(changed))
            return changed, {}

    def metrics(self):
        """Prometheus мәтіндік пішімі: Grafana, Zabbix сияқты құралдарға қосуға болады."""
        with self.lock:
            last = self.series[-1] if self.series else {}
            host = str(self.cfg.site_name).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
            rows = [
                ("ddosguard_up", "gauge", "Қозғалтқыш жұмыс істеп тұр (1) немесе тоқтатылған (0)", int(self.running)),
                ("ddosguard_packets_per_second", "gauge", "Кіріс трафик, пакет/с (брандмауэрге дейін)", last.get("raw", 0)),
                ("ddosguard_passed_packets_per_second", "gauge", "Өткен трафик, пакет/с", last.get("pps", 0)),
                ("ddosguard_syn_per_second", "gauge", "SYN пакеттер, 1/с", last.get("syn", 0)),
                ("ddosguard_unique_sources", "gauge", "Бірегей көз IP саны", last.get("unique", 0)),
                ("ddosguard_anomaly_zscore", "gauge", "Жалпы трафиктің робасты z-көрсеткіші", last.get("z", 0)),
                ("ddosguard_blocked_ips", "gauge", "Қазір бұғатталған IP саны", len(self.blocks.items)),
                ("ddosguard_emergency_mode", "gauge", "Төтенше SYN шегі қосулы (1)", int(self.emergency)),
                ("ddosguard_attack_active", "gauge", "Аномалия белсенді (1)", int(self.attack_active)),
                ("ddosguard_blocks_total", "counter", "Барлық бұғаттар саны", self.stats["blocked"]),
                ("ddosguard_unblocks_total", "counter", "Барлық бұғатты алу саны", self.stats["unblocked"]),
                ("ddosguard_uptime_seconds", "gauge", "Жұмыс уақыты, секунд", int(time.time() - self.started)),
            ]
            out = []
            for name, typ, help_, val in rows:
                out += [f"# HELP {name} {help_}", f"# TYPE {name} {typ}", f'{name}{{host="{host}"}} {val}']
            out += ["# HELP ddosguard_events_total Журнал оқиғалары, деңгей бойынша", "# TYPE ddosguard_events_total counter"]
            for lvl in ("DEBUG", "INFO", "WARNING", "ERROR"):
                out.append(f'ddosguard_events_total{{host="{host}",level="{lvl}"}} {self.events.counts.get(lvl, 0)}')
            return "\n".join(out) + "\n"

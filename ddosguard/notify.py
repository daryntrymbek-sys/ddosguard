"""Хабарландырулар: JSON webhook және Telegram. Желі қатесі бақылауды тоқтатпайды."""
import json
import threading
import time
import urllib.error
import urllib.request


class Notifier:
    def __init__(self, cfg, log=None):
        self.cfg = cfg
        self.log = log or (lambda *a, **k: None)
        self.last, self.lock = {}, threading.Lock()
        self.sent = self.failed = 0

    def enabled(self):
        c = self.cfg
        return bool(c.notify_webhook or (c.telegram_token and c.telegram_chat))

    def _post(self, url, payload):
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "ddosguard/1.0"})
        with urllib.request.urlopen(req, timeout=5) as r:        # noqa: S310 (URL әкімші баптауынан)
            return 200 <= r.status < 300

    def _deliver(self, kind, text, ip):
        c, ok, errs = self.cfg, False, []
        payload = {"source": "ddosguard", "host": c.site_name, "kind": kind, "ip": ip, "text": text,
                   "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
        targets = []
        if c.notify_webhook:
            targets.append(("webhook", c.notify_webhook, payload))
        if c.telegram_token and c.telegram_chat:
            targets.append(("telegram", f"{c.telegram_api.rstrip('/')}/bot{c.telegram_token}/sendMessage",
                            {"chat_id": c.telegram_chat, "text": f"[{c.site_name}] {text}"}))
        for name, url, body in targets:
            try:
                if self._post(url, body):
                    ok = True
                else:
                    errs.append(f"{name}: жауап коды сәтсіз")
            except (urllib.error.URLError, OSError, ValueError) as e:
                errs.append(f"{name}: {getattr(e, 'reason', e)}")
        with self.lock:
            if ok:
                self.sent += 1
            else:
                self.failed += 1
        if errs:
            self.log("ERROR", "notify", "Хабарландыру жіберілмеді: " + "; ".join(errs)[:200], ip=ip)
        return ok, "; ".join(errs)

    def send(self, kind, text, ip=None, key=None, sync=False):
        """Бірдей кілт бойынша cooldown ішінде қайталамайды; фондық ағында жібереді."""
        if not self.enabled():
            return False
        now, key = time.time(), key or kind
        with self.lock:
            if now - self.last.get(key, 0) < self.cfg.notify_cooldown:
                return False
            self.last[key] = now
        if sync:
            return self._deliver(kind, text, ip)[0]
        threading.Thread(target=self._deliver, args=(kind, text, ip), daemon=True).start()
        return True

    def test(self):
        if not self.enabled():
            return False, "Хабарландыру көзі бапталмаған"
        return self._deliver("test", "DDoS Guard: сынақ хабарламасы", None)

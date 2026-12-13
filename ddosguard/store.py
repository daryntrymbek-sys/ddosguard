"""Оқиғалар журналы (JSON Lines) және бұғатталған IP тізімі (JSON)."""
import json
import os
import threading
import time
from collections import deque


class EventLog:
    def __init__(self, data_dir, max_bytes=5_000_000, backups=3):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "events.jsonl")
        self.max_bytes, self.backups = max_bytes, backups
        self.mem = deque(maxlen=1000)
        self.counts = {}
        self.lock = threading.Lock()

    def _rotate(self):
        """events.jsonl -> events.jsonl.1 -> .2 ... (ескілері өшіріледі)."""
        for i in range(self.backups, 0, -1):
            src = self.path if i == 1 else f"{self.path}.{i - 1}"
            if os.path.exists(src):
                if i == self.backups and os.path.exists(f"{self.path}.{i}"):
                    os.remove(f"{self.path}.{i}")
                os.replace(src, f"{self.path}.{i}")

    def log(self, level, kind, msg, ip=None, **extra):
        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "level": level, "kind": kind, "ip": ip, "msg": msg}
        rec.update(extra)
        with self.lock:
            self.mem.appendleft(rec)
            self.counts[level] = self.counts.get(level, 0) + 1
            try:
                if self.backups > 0 and os.path.exists(self.path) and os.path.getsize(self.path) >= self.max_bytes:
                    self._rotate()
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            except OSError:
                pass            # диск қатесі бақылауды тоқтатпауы тиіс
        return rec

    def recent(self, limit=100, level=None, ip=None):
        out = []
        for r in list(self.mem):
            if level and r["level"] != level:
                continue
            if ip and r.get("ip") != ip:
                continue
            out.append(r)
            if len(out) >= limit:
                break
        return out


def read_file(path, limit=50, level=None, ip=None):
    """CLI үшін: файлдан соңғы жазбаларды оқу."""
    if not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if (not level or r["level"] == level) and (not ip or r.get("ip") == ip):
                rows.append(r)
    return rows[-limit:]


class BlockStore:
    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "blocklist.json")
        self.items = {}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    self.items = json.load(f)
            except (OSError, ValueError):
                self.items = {}

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.items, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)

    def add(self, ip, reason, kind, ttl, now=None):
        now = time.time() if now is None else now
        self.items[ip] = {"ts": now, "expires": now + ttl, "reason": reason, "kind": kind}
        self.save()

    def remove(self, ip):
        if self.items.pop(ip, None) is not None:
            self.save()
            return True
        return False

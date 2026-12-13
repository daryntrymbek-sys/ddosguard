import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ddosguard.config import Config
from ddosguard.engine import Engine
from ddosguard.notify import Notifier
from ddosguard.sources import SimSource
from ddosguard.store import EventLog
from ddosguard.web import create_app


def eng(scenario="normal", seed=1, token=None, **over):
    cfg = Config(); cfg.data_dir = tempfile.mkdtemp(prefix="ddg_v2_")
    for k, v in over.items():
        setattr(cfg, k, v)
    e = Engine(cfg, SimSource(scenario, 60, 60, seed))
    return e, create_app(e, token=token).test_client()


class TestConfigValidation(unittest.TestCase):
    def test_valid_update_applies(self):
        c = Config()
        changed, errors = c.update({"syn_per_ip": 45, "z_threshold": 4.0})
        self.assertEqual(errors, {})
        self.assertEqual(c.syn_per_ip, 45)
        self.assertIn("syn_per_ip", changed)

    def test_invalid_update_changes_nothing(self):
        c = Config()
        changed, errors = c.update({"syn_per_ip": 0, "udp_per_ip": 50})
        self.assertIn("syn_per_ip", errors)
        self.assertEqual(c.syn_per_ip, 30)        # қате болса, ештеңе өзгермейді
        self.assertEqual(c.udp_per_ip, 100)

    def test_bool_and_text_rejected_for_numbers(self):
        c = Config()
        _, errors = c.update({"strikes": True, "block_ttl": "abc"})
        self.assertIn("strikes", errors); self.assertIn("block_ttl", errors)

    def test_whitelist_cidr_validation(self):
        c = Config()
        changed, errors = c.update({"whitelist": "127.0.0.1\n10.0.0.0/8"})
        self.assertEqual(errors, {}); self.assertEqual(c.whitelist, ["127.0.0.1", "10.0.0.0/8"])
        _, errors = c.update({"whitelist": ["999.1.1.1"]})
        self.assertIn("whitelist", errors)

    def test_webhook_must_be_http(self):
        c = Config()
        _, errors = c.update({"notify_webhook": "ftp://x"})
        self.assertIn("notify_webhook", errors)
        c.update({"notify_webhook": "https://hooks.example.com/a"})
        self.assertEqual(c.notify_webhook, "https://hooks.example.com/a")

    def test_secret_not_leaked_in_public_view(self):
        c = Config(); c.telegram_token = "123:SECRET"
        self.assertNotIn("SECRET", json.dumps(c.public_view()))
        self.assertEqual(c.public_view()["telegram_token"], "••••••")

    def test_unknown_keys_ignored(self):
        c = Config()
        changed, errors = c.update({"__class__": "x", "nonsense": 1})
        self.assertEqual((changed, errors), ([], {}))


class TestJournalRotation(unittest.TestCase):
    def test_rotates_and_keeps_backups(self):
        d = tempfile.mkdtemp()
        log = EventLog(d, max_bytes=300, backups=2)
        for i in range(200):
            log.log("INFO", "t", "x" * 40 + str(i))
        self.assertTrue(os.path.exists(os.path.join(d, "events.jsonl.1")))
        self.assertTrue(os.path.exists(os.path.join(d, "events.jsonl.2")))
        self.assertFalse(os.path.exists(os.path.join(d, "events.jsonl.3")))   # backups=2

    def test_counts_by_level(self):
        log = EventLog(tempfile.mkdtemp())
        log.log("WARNING", "a", "m"); log.log("WARNING", "a", "m"); log.log("INFO", "a", "m")
        self.assertEqual(log.counts, {"WARNING": 2, "INFO": 1})


class TestNotifier(unittest.TestCase):
    def test_disabled_by_default(self):
        n = Notifier(Config())
        self.assertFalse(n.enabled())
        self.assertFalse(n.send("block", "x"))

    def test_cooldown_suppresses_duplicates(self):
        c = Config(); c.notify_webhook = "http://127.0.0.1:9/none"; c.notify_cooldown = 300
        n = Notifier(c)
        calls = []
        n._deliver = lambda *a, **k: calls.append(a) or (True, "")
        self.assertTrue(n.send("block", "x", key="k"))
        self.assertFalse(n.send("block", "x", key="k"))          # cooldown ішінде
        self.assertTrue(n.send("block", "y", key="other"))

    def test_failure_is_counted_not_raised(self):
        c = Config(); c.notify_webhook = "http://127.0.0.1:9/none"
        n = Notifier(c)
        ok, err = n._deliver("test", "x", None)                  # порт жабық: қате, бірақ ерекше емес
        self.assertFalse(ok); self.assertTrue(err); self.assertEqual(n.failed, 1)


class TestMetrics(unittest.TestCase):
    def test_prometheus_format(self):
        e, _ = eng("syn_flood", 3); e.run_offline(100)
        text = e.metrics()
        self.assertIn("# TYPE ddosguard_blocked_ips gauge", text)
        self.assertIn("# TYPE ddosguard_blocks_total counter", text)
        self.assertIn('ddosguard_events_total{host="server-01",level="WARNING"}', text)
        for line in text.splitlines():
            if line and not line.startswith("#"):
                name, val = line.rsplit(" ", 1)
                float(val)                                       # әр мән сан болуы тиіс

    def test_blocked_count_matches_state(self):
        e, _ = eng("syn_flood", 3); e.run_offline(100)
        self.assertIn(f"ddosguard_blocked_ips{{host=\"server-01\"}} {len(e.blocks.items)}", e.metrics())


class TestWebApi(unittest.TestCase):
    def test_token_required_for_api(self):
        _, c = eng(token="t0k")
        self.assertEqual(c.get("/api/status").status_code, 401)
        self.assertEqual(c.get("/api/status", headers={"X-Token": "t0k"}).status_code, 200)
        self.assertEqual(c.get("/metrics").status_code, 401)

    def test_config_post_validation_returns_fields(self):
        _, c = eng()
        r = c.post("/api/config", json={"syn_per_ip": 0}, headers={})
        self.assertEqual(r.status_code, 400)
        self.assertIn("syn_per_ip", r.get_json()["fields"])

    def test_config_post_applies_and_logs(self):
        e, c = eng()
        r = c.post("/api/config", json={"syn_per_ip": 55})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(e.cfg.syn_per_ip, 55)
        self.assertTrue(any(x["kind"] == "config" for x in e.events.recent(10)))

    def test_config_get_hides_token(self):
        e, c = eng(); e.cfg.telegram_token = "1:SECRET"
        self.assertNotIn("SECRET", c.get("/api/config").get_data(as_text=True))

    def test_block_rejects_bad_ip_and_accepts_good(self):
        _, c = eng()
        self.assertEqual(c.post("/api/block", json={"ip": "999.9.9.9"}).status_code, 400)
        self.assertEqual(c.post("/api/block", json={"ip": "203.0.113.50"}).status_code, 200)
        self.assertEqual(c.post("/api/unblock", json={"ip": "203.0.113.50"}).status_code, 200)

    def test_csv_export_has_header(self):
        e, c = eng(); e.events.log("WARNING", "block", "x", ip="1.2.3.4")
        r = c.get("/api/export/events.csv")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_data(as_text=True).startswith("\ufeffУақыт") or "Уақыт" in r.get_data(as_text=True)[:20])

    def test_top_endpoint_shape(self):
        e, c = eng("syn_flood", 3); e.run_offline(70)
        rows = c.get("/api/top").get_json()
        self.assertTrue(isinstance(rows, list))
        if rows:
            self.assertIn("ip", rows[0]); self.assertIn("blocked", rows[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)

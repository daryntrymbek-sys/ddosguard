import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ddosguard.config import Config
from ddosguard.engine import Engine
from ddosguard.firewall import Firewall, valid_ip
from ddosguard.selftest import evaluate
from ddosguard.sources import ProcSource, SimSource
from ddosguard.store import BlockStore


def make_engine(scenario="normal", seed=1, **cfg_over):
    cfg = Config(); cfg.data_dir = tempfile.mkdtemp(prefix="ddg_test_")
    for k, v in cfg_over.items():
        setattr(cfg, k, v)
    return Engine(cfg, SimSource(scenario, 60, 60, seed))


class TestFirewall(unittest.TestCase):
    def test_ip_validation(self):
        self.assertTrue(valid_ip("203.0.113.5"))
        for bad in ("999.1.1.1", "abc", "1.2.3", "::1", "1.1.1.1; rm -rf /", ""):
            self.assertFalse(valid_ip(bad), bad)

    def test_dryrun_does_not_execute(self):
        fw = Firewall("iptables", apply=False)
        self.assertFalse(fw.real)
        self.assertTrue(fw.block("203.0.113.5", 60))
        self.assertEqual(list(fw.history)[-1], "DRY: iptables -I DDOSGUARD 1 -s 203.0.113.5 -j DROP")

    def test_invalid_ip_never_reaches_command(self):
        fw = Firewall("iptables")
        self.assertFalse(fw.block("1.1.1.1; reboot", 60))
        self.assertEqual(len(fw.history), 0)

    def test_nft_commands(self):
        fw = Firewall("nft")
        fw.block("203.0.113.5", 120); fw.unblock("203.0.113.5")
        self.assertIn("timeout 120s", list(fw.history)[0])
        self.assertIn("delete element", list(fw.history)[1])

    def test_unknown_backend(self):
        with self.assertRaises(ValueError):
            Firewall("pf")


class TestDetection(unittest.TestCase):
    def test_normal_traffic_no_blocks(self):
        for seed in range(10):
            r = evaluate("normal", seed)
            self.assertEqual((r["blocked"], r["emergency"], r["alerts"]), (0, False, 0), seed)

    def test_single_source_attacks_blocked_fast(self):
        for sc in ("syn_flood", "udp_flood", "icmp_flood"):
            r = evaluate(sc, 5)
            self.assertEqual((r["tp"], r["fp"]), (1, 0), sc)
            self.assertLessEqual(r["delay"], 2, sc)

    def test_http_flood_all_bots_blocked(self):
        r = evaluate("http_flood", 5)
        self.assertEqual((r["tp"], r["fp"]), (8, 0))

    def test_distributed_triggers_emergency_not_blocks(self):
        r = evaluate("distributed", 5)
        self.assertTrue(r["emergency"]); self.assertEqual(r["blocked"], 0)

    def test_whitelist_prevents_false_block(self):
        r = evaluate("heavy_client", 5)
        self.assertEqual(r["fp"], 1)                        # ақ тізімсіз: жалған бұғат
        cfg = Config(); cfg.whitelist = ["127.0.0.1", "10.0.9.9"]
        self.assertEqual(evaluate("heavy_client", 5, cfg)["fp"], 0)

    def test_blocked_ip_traffic_is_dropped(self):
        eng = make_engine("syn_flood", 7); eng.run_offline(120)
        self.assertIn("10.9.9.9", eng.blocks.items)
        self.assertLess(eng.series[-1]["pps"], 400)


class TestStateAndTTL(unittest.TestCase):
    def test_ttl_expiry_unblocks(self):
        eng = make_engine("syn_flood", 3, block_ttl=20)
        eng.run_offline(150)
        self.assertNotIn("10.9.9.9", eng.blocks.items)
        self.assertGreaterEqual(eng.stats["unblocked"], 1)

    def test_blocklist_persists(self):
        d = tempfile.mkdtemp()
        BlockStore(d).add("203.0.113.9", "тест", "manual", 60)
        self.assertIn("203.0.113.9", BlockStore(d).items)

    def test_manual_block_protects_whitelist(self):
        eng = make_engine()
        ok, _ = eng.manual_block("127.0.0.1")
        self.assertFalse(ok)
        self.assertTrue(eng.manual_block("203.0.113.9")[0])
        self.assertTrue(eng.manual_unblock("203.0.113.9"))


class TestProcParser(unittest.TestCase):
    def test_parse_fake_proc(self):
        root = tempfile.mkdtemp(); os.makedirs(os.path.join(root, "net"))
        with open(os.path.join(root, "net", "tcp"), "w") as f:
            f.write("  sl  local_address rem_address   st\n"
                    "   0: 0100007F:1F90 0A010203:C350 03 0\n   1: 0100007F:1F90 0A010203:C351 01 0\n"
                    "   2: 0100007F:0035 00000000:0000 0A 0\n")
        with open(os.path.join(root, "net", "dev"), "w") as f:
            f.write("h\nh\n  eth0: 100 50 0\n")
        s = ProcSource(root=root).sample(0)
        self.assertEqual(s.conns["3.2.1.10"], 2); self.assertEqual(s.syn["3.2.1.10"], 1)


class TestConfig(unittest.TestCase):
    def test_update_validates_and_is_atomic(self):
        c = Config()
        ch, err = c.update({"pps_per_ip": 150, "syn_per_ip": -1})
        self.assertEqual(ch, []); self.assertIn("syn_per_ip", err); self.assertEqual(c.pps_per_ip, 100)
        ch, err = c.update({"pps_per_ip": 150, "z_threshold": "4.5"})
        self.assertEqual((sorted(ch), err), (["pps_per_ip", "z_threshold"], {})); self.assertEqual(c.z_threshold, 4.5)

    def test_whitelist_and_urls_validated(self):
        c = Config()
        self.assertIn("whitelist", c.update({"whitelist": ["10.0.0.0/8", "bad"]})[1])
        self.assertIn("notify_webhook", c.update({"notify_webhook": "ftp://x"})[1])
        self.assertEqual(c.update({"whitelist": ["10.0.0.0/8"], "notify_webhook": "https://hooks.example/x"})[1], {})

    def test_secrets_masked_in_public_view(self):
        c = Config(); c.telegram_token = "123:ABC"
        self.assertEqual(c.public_view()["telegram_token"], "••••••")

    def test_live_update_applies_to_engine(self):
        eng = make_engine("syn_flood", 3)
        eng.run_offline(20)
        ch, err = eng.update_config({"window": 5, "whitelist": ["127.0.0.1", "10.9.9.9"]})
        self.assertEqual(err, {}); self.assertEqual(eng.det.win.maxlen, 5)
        eng2 = make_engine("syn_flood", 3); eng2.update_config({"whitelist": ["127.0.0.1", "10.9.9.9"]})
        eng2.run_offline(120)
        self.assertNotIn("10.9.9.9", eng2.blocks.items)          # ақ тізімдегі IP бұғатталмайды


class TestOps(unittest.TestCase):
    def test_log_rotation(self):
        from ddosguard.store import EventLog
        d = tempfile.mkdtemp(); log = EventLog(d, max_bytes=500, backups=2)
        for i in range(60):
            log.log("INFO", "t", "x" * 40 + str(i))
        names = sorted(os.listdir(d))
        self.assertIn("events.jsonl.1", names); self.assertIn("events.jsonl.2", names)
        self.assertNotIn("events.jsonl.3", names)

    def test_metrics_format(self):
        eng = make_engine("normal", 1); eng.run_offline(15)
        m = eng.metrics()
        self.assertIn("# TYPE ddosguard_packets_per_second gauge", m)
        self.assertRegex(m, r'ddosguard_blocked_ips\{host="server-01"\} 0')
        for line in m.splitlines():
            self.assertTrue(line.startswith("#") or " " in line)

    def test_top_talkers_mark_blocked(self):
        eng = make_engine("syn_flood", 4); eng.run_offline(75)
        eng.top = eng._top  # noqa: dummy to keep linter quiet
        eng.top = [{"ip": "10.9.9.9", "pkts": 1500, "syn": 1500, "udp": 0, "icmp": 0, "conns": 600}]
        self.assertTrue(eng.top_talkers()[0]["blocked"])


class TestWeb(unittest.TestCase):
    def setUp(self):
        from ddosguard.web import create_app
        self.eng = make_engine("syn_flood", 2); self.eng.run_offline(80)
        self.c = create_app(self.eng, token="s3cret").test_client()

    def test_auth_required_and_login(self):
        self.assertEqual(self.c.get("/api/status").status_code, 401)
        self.assertEqual(self.c.get("/healthz").status_code, 200)
        self.assertEqual(self.c.post("/api/login", json={"password": "bad"}).status_code, 401)
        self.assertEqual(self.c.post("/api/login", json={"password": "s3cret"}).status_code, 200)
        self.assertEqual(self.c.get("/api/status").status_code, 200)

    def test_header_token_and_csrf(self):
        self.assertEqual(self.c.get("/api/status", headers={"X-Token": "s3cret"}).status_code, 200)
        self.c.post("/api/login", json={"password": "s3cret"})
        self.assertEqual(self.c.post("/api/block", data={"ip": "203.0.113.4"}).status_code, 415)

    def test_login_lockout(self):
        for _ in range(5):
            self.c.post("/api/login", json={"password": "bad"})
        self.assertEqual(self.c.post("/api/login", json={"password": "s3cret"}).status_code, 429)

    def test_config_api(self):
        h = {"X-Token": "s3cret"}
        r = self.c.post("/api/config", json={"pps_per_ip": 0}, headers=h)
        self.assertEqual(r.status_code, 400); self.assertIn("pps_per_ip", r.get_json()["fields"])
        self.assertEqual(self.c.post("/api/config", json={"pps_per_ip": 120}, headers=h).get_json()["changed"], ["pps_per_ip"])

    def test_metrics_and_exports(self):
        h = {"X-Token": "s3cret"}
        self.assertIn("ddosguard_up", self.c.get("/metrics", headers=h).get_data(as_text=True))
        self.assertIn("10.9.9.9", self.c.get("/api/export/blocked.csv", headers=h).get_data(as_text=True))
        self.assertIn("block", self.c.get("/api/export/events.csv", headers=h).get_data(as_text=True))


class TestNotify(unittest.TestCase):
    def test_webhook_delivery_and_cooldown(self):
        import json, threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        got = []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200); self.end_headers()
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        from ddosguard.notify import Notifier
        cfg = Config(); cfg.notify_webhook = f"http://127.0.0.1:{srv.server_port}/hook"; cfg.notify_cooldown = 60
        n = Notifier(cfg)
        self.assertTrue(n.send("block", "IP бұғатталды", "203.0.113.9", sync=True))
        self.assertFalse(n.send("block", "қайталау", "203.0.113.9", sync=True))      # cooldown
        self.assertTrue(n.test()[0])
        srv.shutdown()
        self.assertEqual(got[0]["kind"], "block"); self.assertEqual(got[0]["ip"], "203.0.113.9")
        self.assertEqual(len(got), 2)

    def test_unreachable_target_does_not_raise(self):
        from ddosguard.notify import Notifier
        cfg = Config(); cfg.notify_webhook = "http://127.0.0.1:9/none"
        ok, msg = Notifier(cfg).test()
        self.assertFalse(ok); self.assertTrue(msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)

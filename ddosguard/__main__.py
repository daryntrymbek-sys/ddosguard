"""Командалық жол: python -m ddosguard <команда>"""
import argparse
import json
import os
import sys
import time

from . import __version__
from .config import load
from .engine import Engine
from .firewall import Firewall, valid_ip
from .sources import ProcSource, SimSource, SniffSource, SCENARIOS
from .store import BlockStore, EventLog, read_file


def make_source(args, cfg):
    if args.source == "sim":
        return SimSource(getattr(args, "scenario", "normal"), start=int(getattr(args, "start", 20)),
                         duration=int(getattr(args, "duration", 40)))
    if args.source == "proc":
        return ProcSource(cfg.interval)
    return SniffSource(cfg.interval, getattr(args, "iface", None))


def make_engine(args, cfg):
    cfg.backend = args.backend or cfg.backend
    fw = Firewall(cfg.backend, apply=bool(args.apply))
    return Engine(cfg, make_source(args, cfg), fw)


def cmd_monitor(args, cfg):
    eng = make_engine(args, cfg)
    print(f"DDoS Guard {__version__} | дереккөз: {args.source} | бэкенд: {cfg.backend} | "
          f"{'НАҚТЫ РЕЖИМ' if eng.fw.real else 'dry-run (ережелер қолданылмайды)'} | тоқтату: Ctrl+C")
    if args.limits:
        eng.set_limits(True)
    try:
        for _ in range(args.ticks or 10 ** 9):
            r = eng.step(eng.source.sample(eng.tick))
            flag = "АНОМАЛИЯ" if r["spike"] else "қалыпты"
            print(f"[{time.strftime('%H:%M:%S')}] пакет/с={r['total']:<6} SYN={r['syn']:<5} IP={r['unique']:<5} "
                  f"z={r['z']:<7} {flag:<9} бұғат={len(eng.blocks.items)}" + ("  [ТӨТЕНШЕ ШЕКТЕУ]" if eng.emergency else ""))
            if eng.source.name != "sniff":
                time.sleep(cfg.interval)
    except KeyboardInterrupt:
        print("\nТоқтатылды.")
    return 0


def cmd_dashboard(args, cfg):
    from .web import create_app
    token = args.token or os.environ.get("DDOSGUARD_TOKEN")
    if args.host not in ("127.0.0.1", "localhost", "::1") and not token:
        print("Қауіпсіздік: сыртқы желіге ашу үшін --token (немесе DDOSGUARD_TOKEN) міндетті."); return 2
    eng = make_engine(args, cfg)
    app = create_app(eng, token=token, config_path=args.config)
    eng.start()
    print(f"Панель: http://{args.host}:{args.port}   (дереккөз: {args.source}, бэкенд: {cfg.backend}, "
          f"кіру: {'құпиясөзбен' if token else 'ашық (тек жергілікті)'})")
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


def cmd_notify_test(args, cfg):
    from .notify import Notifier
    ok, msg = Notifier(cfg).test()
    print("Хабарландыру жіберілді" if ok else f"Жіберілмеді: {msg}")
    return 0 if ok else 1


def cmd_logs(args, cfg):
    rows = read_file(os.path.join(cfg.data_dir, "events.jsonl"), args.n, args.level, args.ip)
    for r in rows:
        print(f"{r['ts']} {r['level']:<8} {r['kind']:<10} {str(r.get('ip') or '-'):<16} {r['msg']}")
    if not rows:
        print("Журнал бос.")
    if args.follow:
        path, pos = os.path.join(cfg.data_dir, "events.jsonl"), os.path.getsize(os.path.join(cfg.data_dir, "events.jsonl")) if os.path.exists(os.path.join(cfg.data_dir, "events.jsonl")) else 0
        try:
            while True:
                time.sleep(1)
                if os.path.exists(path) and os.path.getsize(path) > pos:
                    with open(path, encoding="utf-8") as f:
                        f.seek(pos)
                        for line in f:
                            r = json.loads(line)
                            if (not args.level or r["level"] == args.level) and (not args.ip or r.get("ip") == args.ip):
                                print(f"{r['ts']} {r['level']:<8} {r['kind']:<10} {str(r.get('ip') or '-'):<16} {r['msg']}")
                        pos = f.tell()
        except KeyboardInterrupt:
            pass
    return 0


def cmd_blocklist(args, cfg):
    items = BlockStore(cfg.data_dir).items
    if not items:
        print("Бұғатталған IP жоқ."); return 0
    for ip, i in sorted(items.items(), key=lambda x: -x[1]["ts"]):
        left = max(0, int(i["expires"] - time.time()))
        print(f"{ip:<16} {i['kind']:<12} қалған уақыт: {left:>5} с   {i['reason']}")
    return 0


def _fw(args, cfg):
    cfg.backend = args.backend or cfg.backend
    return Firewall(cfg.backend, apply=bool(args.apply))


def cmd_block(args, cfg):
    if not valid_ip(args.ip):
        print("IPv4 мекенжайы дұрыс емес"); return 2
    fw, log = _fw(args, cfg), EventLog(cfg.data_dir)
    fw.setup(); fw.block(args.ip, cfg.block_ttl)
    BlockStore(cfg.data_dir).add(args.ip, "қолмен бұғатталды (CLI)", "manual", cfg.block_ttl)
    log.log("WARNING", "block", "IP қолмен бұғатталды (CLI)", ip=args.ip)
    print("\n".join(fw.history)); return 0


def cmd_unblock(args, cfg):
    fw, log = _fw(args, cfg), EventLog(cfg.data_dir)
    fw.unblock(args.ip); BlockStore(cfg.data_dir).remove(args.ip)
    log.log("INFO", "unblock", "IP бұғаты қолмен алынды (CLI)", ip=args.ip)
    print("\n".join(fw.history)); return 0


def cmd_limits(args, cfg):
    fw = _fw(args, cfg)
    if args.action == "apply":
        fw.setup(); fw.apply_limits(cfg)
    elif args.action == "remove":
        fw.remove_limits()
    else:
        fw.apply_limits(cfg)
    print("\n".join(fw.history))
    if not fw.real:
        print("\n(dry-run: командалар орындалған жоқ. Нақты қолдану: --backend iptables --apply, root құқығымен)")
    return 0


def cmd_cleanup(args, cfg):
    fw = _fw(args, cfg); fw.cleanup(); print("\n".join(fw.history)); return 0


def cmd_selftest(args, cfg):
    from .selftest import run_all
    print(f"{'сценарий':<13}{'шабуылдаушы':>12}{'бұғат':>7}{'дұрыс':>7}{'қате':>6}{'кідіріс,с':>11}{'шектеу':>8}{'ең жоғары':>11}{'өткен орта':>12}")
    for r in run_all(args.seed):
        print(f"{r['scenario']:<13}{r['attackers']:>12}{r['blocked']:>7}{r['tp']:>7}{r['fp']:>6}"
              f"{str(r['delay']) if r['delay'] is not None else '-':>11}{'иә' if r['emergency'] else '-':>8}{r['raw_peak']:>11}{r['pass_mean']:>12}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ddosguard", description="Linux жүйелерінде DDoS анықтау және трафикті шектеу")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--backend", choices=["dryrun", "iptables", "nft"])
    ap.add_argument("--apply", action="store_true", help="ережелерді нақты қолдану (root қажет)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("monitor", "dashboard"):
        p = sub.add_parser(name)
        p.add_argument("--source", choices=["sim", "proc", "sniff"], default="sim")
        p.add_argument("--scenario", choices=SCENARIOS, default="normal")
        p.add_argument("--start", default=20); p.add_argument("--duration", default=40)
        p.add_argument("--iface")
        if name == "monitor":
            p.add_argument("--ticks", type=int); p.add_argument("--limits", action="store_true")
        else:
            p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=5000)
            p.add_argument("--token")
    p = sub.add_parser("logs"); p.add_argument("-n", type=int, default=50); p.add_argument("--level"); p.add_argument("--ip"); p.add_argument("-f", "--follow", action="store_true")
    sub.add_parser("blocklist")
    for name in ("block", "unblock"):
        sub.add_parser(name).add_argument("ip")
    p = sub.add_parser("limits"); p.add_argument("action", choices=["show", "apply", "remove"], nargs="?", default="show")
    sub.add_parser("cleanup")
    sub.add_parser("notify-test")
    p = sub.add_parser("selftest"); p.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv)
    cfg = load(args.config)
    return {"monitor": cmd_monitor, "dashboard": cmd_dashboard, "logs": cmd_logs, "blocklist": cmd_blocklist,
            "block": cmd_block, "unblock": cmd_unblock, "limits": cmd_limits, "cleanup": cmd_cleanup,
            "selftest": cmd_selftest, "notify-test": cmd_notify_test}[args.cmd](args, cfg)


if __name__ == "__main__":
    sys.exit(main())

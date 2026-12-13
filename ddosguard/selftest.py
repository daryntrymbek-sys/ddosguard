"""Сценарийлер бойынша жүйені тексеру (виртуалды уақытта, нақты күту жоқ)."""
import copy
import shutil
import tempfile

from .config import Config
from .engine import Engine
from .sources import SCENARIOS, SimSource

START, DURATION, TICKS = 60, 60, 240


def evaluate(scenario, seed=None, cfg=None, ticks=TICKS):
    cfg = copy.deepcopy(cfg or Config())
    cfg.data_dir = tempfile.mkdtemp(prefix="ddg_")
    try:
        src = SimSource(scenario, START, DURATION, seed)
        eng = Engine(cfg, src)
        eng.run_offline(ticks)
        att = src.attackers
        blocked = {ip for _, ip, _ in eng.block_events}
        acts = [t for t, _, _ in eng.block_events] + eng.emergency_events
        first = min(acts) if acts else None
        series = eng.series
        during = [x for x in series if START + 10 <= x["tick"] < START + DURATION]
        raw_peak = max((x["raw"] for x in series), default=0)
        return {"scenario": scenario, "attackers": len(att), "blocked": len(blocked), "tp": len(blocked & att),
                "fp": len(blocked - att), "emergency": bool(eng.emergency_events),
                "delay": (first - START) if first is not None else None,
                "raw_peak": raw_peak,
                "pass_mean": round(sum(x["pps"] for x in during) / max(len(during), 1)) if during else 0,
                "raw_mean": round(sum(x["raw"] for x in during) / max(len(during), 1)) if during else 0,
                "syn_pass": round(min((x["syn_pass"] for x in series), default=1.0), 2),
                "alerts": sum(1 for x in series if x["spike"])}
    finally:
        shutil.rmtree(cfg.data_dir, ignore_errors=True)


def run_all(seed=1):
    return [evaluate(sc, seed) for sc in SCENARIOS]

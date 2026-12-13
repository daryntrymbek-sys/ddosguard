import ipaddress
import json
import os
from dataclasses import dataclass, field, asdict


@dataclass
class Config:
    interval: float = 1.0        # өлшеу қадамы, секунд
    window: int = 3              # IP бойынша жылжымалы терезе (қадам саны)
    pps_per_ip: int = 100        # бір IP-ден рұқсат етілген пакет/с
    syn_per_ip: int = 30         # бір IP-ден рұқсат етілген SYN/с
    udp_per_ip: int = 100        # бір IP-ден рұқсат етілген UDP пакет/с
    icmp_per_ip: int = 20        # бір IP-ден рұқсат етілген ICMP пакет/с
    conn_per_ip: int = 100       # бір IP-ден рұқсат етілген қосылым саны
    strikes: int = 2             # қатарынан неше қадам асса бұғаттау
    block_ttl: int = 600         # бұғат мерзімі, секунд
    max_blocks: int = 1000       # бір мезгілдегі бұғаттың ең көп саны
    z_threshold: float = 3.5     # жаһандық аномалия үшін робасты z табалдырығы
    min_pps: int = 500           # жаһандық дабыл үшін ең аз пакет/с
    baseline: int = 60           # базалық деңгей терезесі (қадам саны)
    global_syn_cap: int = 800    # таралған шабуылда SYN/с шегі (төтенше режим)
    calm_ticks: int = 15         # төтенше режимді өшіру үшін тыныш қадамдар
    whitelist: list = field(default_factory=lambda: ["127.0.0.1"])
    whitelist_private: bool = False   # жеке желі (10.x, 192.168.x) мекенжайларын бұғаттамау
    backend: str = "dryrun"      # dryrun | iptables | nft
    data_dir: str = "data"
    site_name: str = "server-01"           # панельде және метрикада көрсетілетін атау
    notify_webhook: str = ""               # хабарландыру: JSON webhook (Slack, Teams, өз қызметі)
    telegram_token: str = ""               # хабарландыру: Telegram бот токені
    telegram_chat: str = ""                # хабарландыру: Telegram чат идентификаторы
    telegram_api: str = "https://api.telegram.org"
    notify_cooldown: int = 30              # бірдей хабарламаның ең аз аралығы, секунд
    log_max_bytes: int = 5_000_000         # журнал файлының айналым өлшемі
    log_backups: int = 3                   # сақталатын ескі журнал файлдарының саны

    def to_dict(self):
        return asdict(self)

    # ---- баптауларды панельден өзгерту (валидациямен)
    EDITABLE = {
        "pps_per_ip": (int, 1, 1_000_000), "syn_per_ip": (int, 1, 1_000_000), "udp_per_ip": (int, 1, 1_000_000),
        "icmp_per_ip": (int, 1, 1_000_000), "conn_per_ip": (int, 1, 1_000_000), "window": (int, 1, 60),
        "strikes": (int, 1, 20), "block_ttl": (int, 10, 86400), "max_blocks": (int, 1, 100_000),
        "z_threshold": (float, 1.0, 20.0), "min_pps": (int, 1, 10_000_000), "baseline": (int, 10, 600),
        "global_syn_cap": (int, 10, 10_000_000), "calm_ticks": (int, 1, 3600), "notify_cooldown": (int, 0, 86400),
    }

    def update(self, data):
        """Параметрлерді тексеріп қолданады. Қате болса, ештеңе өзгертілмейді. -> (өзгерген кілттер, қателер)"""
        errors, new = {}, {}
        for k, v in (data or {}).items():
            if k in self.EDITABLE:
                typ, lo, hi = self.EDITABLE[k]
                try:
                    if isinstance(v, bool):
                        raise ValueError
                    x = typ(v)
                except (TypeError, ValueError):
                    errors[k] = "Сан енгізіңіз"; continue
                if not lo <= x <= hi:
                    errors[k] = f"Мән {lo} мен {hi} аралығында болуы керек"; continue
                new[k] = x
            elif k == "whitelist":
                items = [str(x).strip() for x in (v if isinstance(v, list) else str(v).splitlines()) if str(x).strip()]
                bad = []
                for it in items:
                    try:
                        ipaddress.ip_network(it, strict=False)
                    except ValueError:
                        bad.append(it)
                if bad:
                    errors[k] = "Дұрыс емес мекенжай: " + ", ".join(bad[:3])
                elif len(items) > 500:
                    errors[k] = "Тізім тым ұзын (ең көбі 500)"
                else:
                    new[k] = items
            elif k == "notify_webhook":
                s = str(v).strip()
                if s and not (s.startswith("http://") or s.startswith("https://")) or len(s) > 300:
                    errors[k] = "URL http:// немесе https:// деп басталуы керек"
                else:
                    new[k] = s
            elif k in ("telegram_token", "telegram_chat", "site_name"):
                s = str(v).strip()
                if "\n" in s or "\r" in s or len(s) > (40 if k == "site_name" else 100):
                    errors[k] = "Мән дұрыс емес немесе тым ұзын"
                elif k == "site_name" and not s:
                    errors[k] = "Атау бос болмауы керек"
                else:
                    new[k] = s
        if errors:
            return [], errors
        changed = [k for k, v in new.items() if getattr(self, k) != v]
        for k, v in new.items():
            setattr(self, k, v)
        return changed, {}

    def public_view(self):
        d = {k: getattr(self, k) for k in self.EDITABLE}
        d.update(whitelist=list(self.whitelist), site_name=self.site_name, notify_webhook=self.notify_webhook,
                 telegram_chat=self.telegram_chat, telegram_token="••••••" if self.telegram_token else "")
        return d

    def save(self, path):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)


def load(path=None):
    cfg = Config()
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for k, v in json.load(f).items():
                if hasattr(cfg, k):
                    setattr(cfg, k, v)
    return cfg

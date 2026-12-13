# DDoS Guard: API сипаттамасы (v1.0)

Барлық жауап JSON (`/metrics` пен CSV-ден басқа). Қате жағдайда: `{"error": "..."}`, валидация қатесінде
қосымша `"fields": {"параметр": "себебі"}`.

Аутентификация: бір токен (`--token` немесе `DDOSGUARD_TOKEN` ортам айнымалысы). Токен берілмесе, тек
127.0.0.1 мекенжайында ғана іске қосуға болады. Панель үшін токен `/api/login` арқылы құпиясөз ретінде беріледі
(сессия cookie), скрипт үшін — `X-Token: <токен>` тақырыбы.

| Әдіс | Жол | Міндеті | Жауап |
|---|---|---|---|
| GET | `/healthz` | Тірі ме — жүйе тексеруі | `{"status":"ok","running":bool,"version":"1.0"}` |
| GET | `/metrics` | Prometheus мәтіндік метрикасы (Grafana, Zabbix) | `text/plain` |
| GET | `/api/auth` | Аутентификация керек пе, сессия бар ма | `{"required":bool,"authed":bool,"site":"..."}` |
| POST | `/api/login` | Құпиясөз арқылы кіру | `{"ok":true}` немесе 401 |
| POST | `/api/logout` | Сессияны жабу | `{"ok":true}` |
| GET | `/api/status` | Күй: режим, көздер, соңғы өлшем, бұғат саны, uptime | JSON |
| GET | `/api/series?n=300` | Соңғы n қадамдағы трафик (график үшін, ең көбі 600) | `[{tick,t,raw,pps,syn,udp,icmp,unique,z,spike,blocked,emergency,...}]` |
| GET | `/api/top` | Ең көп трафик жіберген 10 көз | `[{ip,pkts,syn,udp,icmp,conns,blocked}]` |
| GET | `/api/blocked` | Бұғатталған IP тізімі | `[{ip,ts,expires,reason,kind}]` |
| POST | `/api/block` | IP-ді қолмен бұғаттау | `{"ip":"203.0.113.7","reason":"..."}` → 200 / 400 |
| POST | `/api/unblock` | Бұғатты алу | `{"ip":"..."}` → 200 / 404 |
| GET | `/api/logs?level=&kind=&ip=&q=&limit=` | Журнал, сүзгімен | `[{ts,level,kind,ip,msg}]` |
| GET | `/api/export/events.csv` | Журналды CSV-ге экспорттау (Excel-де ашылады) | `text/csv` |
| GET | `/api/export/blocked.csv` | Бұғат тізімін CSV-ге экспорттау | `text/csv` |
| GET | `/api/commands` | Соңғы брандмауэр командалары (dry-run немесе нақты) | `["DRY: iptables ...", ...]` |
| POST | `/api/engine` | `{"action":"start"\|"stop"}` — бақылауды басқару | `{"ok":true}` |
| POST | `/api/limits` | `{"on":true\|false}` — IP бойынша шектеулер | `{"ok":true,"limits_on":bool}` |
| POST | `/api/scenario` | Модельдеу сценарийі (тек `--source sim`) | 200 / 400 |
| GET | `/api/config` | Баптаулар (құпия токен көрсетілмейді) | JSON |
| POST | `/api/config` | Баптауларды жұмыс кезінде өзгерту (валидациямен) | `{"changed":[...]}` → 200; қате → 400 + `fields` |
| POST | `/api/notify/test` | Сынақ хабарламасы (webhook/Telegram) | `{"ok":true}` немесе 400 |

## Баптау валидациясы

Сандық параметрлердің диапазоны `Config.EDITABLE` ішінде көрсетілген (мысалы `syn_per_ip`: 1–1 000 000,
`block_ttl`: 10–86 400 с). Бүтін санның орнына bool немесе мәтін берілсе — қате. Қате болса **ешбір параметр
өзгермейді** (толық немесе ештеңе). `whitelist` — IP немесе CIDR тізімі (әр жолға біреуден). `notify_webhook`
міндетті түрде `http://` немесе `https://` деп басталады.

## Prometheus метрикалары

`ddosguard_up`, `ddosguard_packets_per_second`, `ddosguard_passed_packets_per_second`, `ddosguard_syn_per_second`,
`ddosguard_unique_sources`, `ddosguard_anomaly_zscore`, `ddosguard_blocked_ips`, `ddosguard_emergency_mode`,
`ddosguard_attack_active` (gauge); `ddosguard_blocks_total`, `ddosguard_unblocks_total`,
`ddosguard_events_total{level=...}` (counter); `ddosguard_uptime_seconds`. Әр метрикада `host` белгісі бар.

Prometheus конфигы мысалы:
```yaml
scrape_configs:
  - job_name: ddosguard
    authorization: {type: Bearer, credentials: "ТОКЕН"}   # немесе X-Token тақырыбы
    static_configs: [{targets: ["server-01:5000"]}]
    metrics_path: /metrics
```

## Хабарландырулар

- **Webhook:** JSON POST: `{"source","host","kind","ip","text","ts"}`. Slack/Teams-ке арналған жеке интеграция
  қажет болса, осы форматты аралық қызметте түрлендіріңіз.
- **Telegram:** `telegram_token` (BotFather) және `telegram_chat` (чат ID). Хабарлама `[хост] мәтін` түрінде келеді.
- Бірдей оқиға үшін `notify_cooldown` секунд ішінде қайта жіберілмейді. Желі қатесі журналға жазылады,
  бақылауды тоқтатпайды.

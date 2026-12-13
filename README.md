# DDoS Guard

Linux жүйелерінде DDoS шабуылдарын анықтау және желілік трафикті шектеу жүйесі (дипломдық жоба).

Мүмкіндіктер: Python арқылы трафикті талдау (`/proc`, `AF_PACKET`, модельдеуіш), күдікті IP-ді
iptables/nftables арқылы бұғаттау, IP бойынша трафикті шектеу, таралған шабуылда төтенше SYN шегі,
оқиғалар журналы және веб-панель.

## Орнату (Windows, VS Code: модельдеу режимі)
```
pip install flask
python -m ddosguard selftest
python -m ddosguard dashboard --source sim
```
Панель: http://127.0.0.1:5000

## Linux (нақты режим)
```
sudo apt install python3 python3-pip iptables
pip install flask
python3 -m ddosguard monitor --source proc            # dry-run: ережелер қолданылмайды
sudo python3 -m ddosguard --backend iptables --apply monitor --source proc --limits
sudo python3 -m ddosguard --backend iptables --apply dashboard --source sniff --iface eth0 --token СІЗДІҢ_ТОКЕН
```
**Қауіпсіздік:** әдепкі режим `dryrun`: командалар тек журналға жазылады. Нақты қолдану үшін `--apply`
және root қажет. Алдымен виртуалды машинада тексеріңіз, `whitelist` ішіне өз IP-іңізді қосыңыз.


## Веб-панель және мониторинг (1.0)
- Панель: `python -m ddosguard dashboard --source sim` → `http://127.0.0.1:5000`
- Қауіпсіздік: `--token СІЗДІҢ_ТОКЕН` (немесе `DDOSGUARD_TOKEN`). Токенсіз сыртқы желіге ашу бұғатталады.
- Метрика: `/metrics` (Prometheus), журнал экспорты: `/api/export/events.csv`
- Толық API сипаттамасы: `docs/API.md`. Өзгерістер: `CHANGELOG.md`.

## Тесттер
`python -m unittest discover -s tests -v` (50 тест).

## Командалар
| Команда | Мақсаты |
|---|---|
| `monitor` | консольде бақылау |
| `dashboard` | веб-панель |
| `logs [-n 50] [--level WARNING] [--ip IP] [-f]` | журналды қарау |
| `blocklist`, `block IP`, `unblock IP` | бұғат тізімі |
| `limits show/apply/remove` | IP бойынша трафик шектеулері |
| `cleanup` | құрылған ережелерді жою |
| `selftest` | барлық сценарийді тексеру |

Тесттер: `python -m unittest discover -s tests -v`

Файлдар: `ddosguard/` (код), `templates/`, `static/` (панель), `config.json`, `deploy/` (systemd, sysctl), `docs/results.json` (эксперимент нәтижелері).

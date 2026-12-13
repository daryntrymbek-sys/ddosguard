"""Flask панелі: күй, график, бұғат тізімі, логтар, баптаулар, экспорт, /metrics. Аутентификация: сессия немесе X-Token."""
import csv
import hmac
import io
import os
import time

from flask import Flask, Response, jsonify, render_template, request, session

from .firewall import valid_ip
from .sources import SCENARIOS

PUBLIC = ("/api/login", "/api/logout", "/api/auth")


def create_app(engine, token=None, config_path=None):
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.secret_key = os.urandom(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=64 * 1024)
    fails = {}                                           # IP -> [қате саны, бұғат уақыты]

    def authed():
        if not token:
            return True
        hdr = request.headers.get("X-Token", "")
        return bool(session.get("ok")) or (bool(hdr) and hmac.compare_digest(hdr, token))

    @app.before_request
    def guard():
        p = request.path
        if p == "/healthz" or not (p.startswith("/api/") or p == "/metrics"):
            return None
        if p not in PUBLIC and not authed():
            return jsonify(error="Жүйеге кіру қажет"), 401
        # CSRF: cookie сессиясымен өзгертетін сұраныс тек JSON болуы тиіс (форма арқылы жіберілмейді)
        if request.method in ("POST", "DELETE", "PUT") and not request.is_json and not request.headers.get("X-Token"):
            return jsonify(error="Content-Type: application/json қажет"), 415
        return None

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok", running=engine.running, version=engine.status()["version"])

    @app.get("/metrics")
    def metrics():
        return Response(engine.metrics(), mimetype="text/plain; version=0.0.4; charset=utf-8")

    # ---------- аутентификация
    @app.get("/api/auth")
    def auth_state():
        return jsonify(required=bool(token), authed=authed(), site=engine.cfg.site_name)

    @app.post("/api/login")
    def login():
        ip = request.remote_addr or "?"
        f = fails.setdefault(ip, [0, 0.0])
        if time.time() < f[1]:
            return jsonify(error="Тым көп әрекет. Бір минуттан кейін қайталаңыз."), 429
        pw = str((request.get_json(silent=True) or {}).get("password", ""))
        if not token or hmac.compare_digest(pw, token):
            fails[ip] = [0, 0.0]
            session["ok"] = True
            engine.events.log("INFO", "auth", "Панельге кіру сәтті", ip=ip)
            return jsonify(ok=True)
        f[0] += 1
        if f[0] >= 5:
            f[0], f[1] = 0, time.time() + 60
        engine.events.log("WARNING", "auth", "Панельге кіру әрекеті сәтсіз", ip=ip)
        return jsonify(error="Құпиясөз қате"), 401

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    # ---------- деректер
    @app.get("/api/status")
    def status():
        return jsonify(engine.status())

    @app.get("/api/series")
    def series():
        n = min(600, max(10, request.args.get("n", 120, type=int)))
        with engine.lock:
            return jsonify(list(engine.series)[-n:])

    @app.get("/api/top")
    def top():
        return jsonify(engine.top_talkers())

    @app.get("/api/blocked")
    def blocked():
        with engine.lock:
            return jsonify([{"ip": ip, **i} for ip, i in engine.blocks.items.items()])

    @app.get("/api/logs")
    def logs():
        limit = min(500, max(1, request.args.get("limit", 100, type=int)))
        rows = engine.events.recent(500, request.args.get("level") or None, request.args.get("ip") or None)
        kind, q = request.args.get("kind"), (request.args.get("q") or "").lower()
        if kind:
            rows = [r for r in rows if r["kind"] == kind]
        if q:
            rows = [r for r in rows if q in r["msg"].lower()]
        return jsonify(rows[:limit])

    @app.get("/api/commands")
    def commands():
        return jsonify(list(engine.fw.history)[-40:])

    # ---------- экспорт
    def csv_response(name, header, rows):
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(header)
        w.writerows(rows)
        return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename={name}"})

    @app.get("/api/export/events.csv")
    def export_events():
        rows = engine.events.recent(1000)
        return csv_response("events.csv", ["Уақыт", "Деңгей", "Түрі", "IP", "Хабарлама"],
                            [[r["ts"], r["level"], r["kind"], r.get("ip") or "", r["msg"]] for r in rows])

    @app.get("/api/export/blocked.csv")
    def export_blocked():
        with engine.lock:
            items = list(engine.blocks.items.items())
        f = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        return csv_response("blocked.csv", ["IP", "Түрі", "Себебі", "Бұғатталды", "Аяқталады"],
                            [[ip, i["kind"], i["reason"], f(i["ts"]), f(i["expires"])] for ip, i in items])

    # ---------- басқару
    @app.post("/api/engine")
    def eng_ctl():
        act = (request.get_json(silent=True) or {}).get("action")
        if act == "start":
            engine.start()
        elif act == "stop":
            engine.stop()
        else:
            return jsonify(error="action: start | stop"), 400
        return jsonify(ok=True)

    @app.post("/api/scenario")
    def scenario():
        d = request.get_json(silent=True) or {}
        if engine.source.name != "sim":
            return jsonify(error="Сценарий тек модельдеу режимінде бар"), 400
        if d.get("scenario") not in SCENARIOS:
            return jsonify(error="Белгісіз сценарий"), 400
        try:
            dur = min(300, max(5, int(d.get("duration", 40))))
        except (TypeError, ValueError):
            return jsonify(error="Ұзақтығы сан болуы керек"), 400
        engine.source.trigger(d["scenario"], engine.tick, dur)
        engine.events.log("INFO", "sim", f"Сценарий қосылды: {d['scenario']} ({dur} с)")
        return jsonify(ok=True)

    @app.post("/api/block")
    def block():
        d = request.get_json(silent=True) or {}
        ip = str(d.get("ip", "")).strip()
        if not valid_ip(ip):
            return jsonify(error="IPv4 мекенжайы дұрыс емес"), 400
        ok, msg = engine.manual_block(ip, str(d.get("reason") or "қолмен бұғатталды")[:80])
        return (jsonify(ok=True) if ok else (jsonify(error=msg), 400))

    @app.post("/api/unblock")
    def unblock():
        ip = str((request.get_json(silent=True) or {}).get("ip", "")).strip()
        return jsonify(ok=True) if valid_ip(ip) and engine.manual_unblock(ip) else (jsonify(error="IP бұғатта жоқ"), 404)

    @app.post("/api/limits")
    def limits():
        engine.set_limits(bool((request.get_json(silent=True) or {}).get("on")))
        return jsonify(ok=True, limits_on=engine.limits_on)

    @app.get("/api/config")
    def get_config():
        return jsonify(engine.cfg.public_view())

    @app.post("/api/config")
    def set_config():
        data = request.get_json(silent=True) or {}
        if data.get("telegram_token") == "••••••":          # өзгермеген құпия мән
            data.pop("telegram_token")
        changed, errors = engine.update_config(data)
        if errors:
            return jsonify(error="Баптаулар дұрыс емес", fields=errors), 400
        if changed and config_path:
            try:
                engine.cfg.save(config_path)
            except OSError as e:
                return jsonify(ok=True, changed=changed, warning=f"Файлға сақталмады: {e}")
        return jsonify(ok=True, changed=changed)

    @app.post("/api/notify/test")
    def notify_test():
        ok, msg = engine.notifier.test()
        engine.events.log("INFO" if ok else "WARNING", "notify", "Сынақ хабарламасы " + ("жіберілді" if ok else "жіберілмеді"))
        return (jsonify(ok=True) if ok else (jsonify(error=msg or "Жіберілмеді"), 502))

    return app

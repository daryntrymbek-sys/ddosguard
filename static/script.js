"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const nf = new Intl.NumberFormat("ru-RU");
const fmt = n => nf.format(Math.round(Number(n) || 0)).replace(/\u00a0|\u202f/g, " ");
const pad = n => String(n).padStart(2, "0");
const clock = t => { const d = new Date(t * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const remain = s => { s = Math.max(0, Math.round(s)); return s >= 3600 ? `${Math.floor(s / 3600)}:${pad(Math.floor(s % 3600 / 60))}:${pad(s % 60)}` : `${pad(Math.floor(s / 60))}:${pad(s % 60)}`; };

const PAGES = {overview: "Шолу", events: "Оқиғалар", blocked: "Бұғат тізімі", rules: "Ережелер", settings: "Баптаулар", sandbox: "Сынақ ортасы"};
const KIND = {block: "Бұғат", unblock: "Бұғат алынды", anomaly: "Аномалия", emergency: "Төтенше режим", limits: "Шектеу", config: "Баптау", auth: "Кіру",
  notify: "Хабарландыру", sim: "Модельдеу", start: "Іске қосу", engine: "Қозғалтқыш", whitelist: "Ақ тізім", firewall: "Брандмауэр"};
const SOURCE = {sim: "Модельдеу (синтетикалық)", proc: "/proc/net (Linux)", sniff: "AF_PACKET (шикі пакет)"};
const SCEN = [
  ["syn_flood", "SYN flood", "Бір IP секундына ≈ 1500 SYN жібереді", "бұғатталады"],
  ["udp_flood", "UDP flood", "Бір IP ≈ 3000 UDP пакет/с жібереді", "бұғатталады"],
  ["icmp_flood", "ICMP flood", "Бір IP ≈ 800 ICMP пакет/с жібереді", "бұғатталады"],
  ["http_flood", "Қосылымдар флуды", "8 бот, әрқайсысы ≈ 400 пакет/с және ≈ 300 қосылым", "бұғатталады"],
  ["distributed", "Таралған DDoS", "1500 бот × ≈ 3 пакет/с: жеке IP шектен аспайды", "төтенше шектеу"],
  ["low_rate", "Төмен қарқынды шабуыл", "Бір IP 40 пакет/с: шектен төмен", "анықталмайды"],
  ["heavy_client", "Белсенді заңды клиент", "Бір IP ≈ 150 пакет/с (шектен жоғары)", "қате бұғат мысалы"],
  ["flash_crowd", "Заңды трафик өсімі", "400 жаңа пайдаланушы бір мезгілде келеді", "төтенше режим, зиянсыз"],
  ["normal", "Қалыпты трафик", "Тек заңды пайдаланушылар", "әрекет жоқ"]];
const SCHEMA = {
  gDetect: [["syn_per_ip", "SYN шегі", "SYN/с"], ["udp_per_ip", "UDP шегі", "пакет/с"], ["icmp_per_ip", "ICMP шегі", "пакет/с"],
    ["pps_per_ip", "Жалпы пакет шегі", "пакет/с"], ["conn_per_ip", "Қосылым шегі", "қосылым"], ["window", "Орташалау терезесі", "қадам (1–60)"],
    ["strikes", "Бұғат үшін қатарынан асу", "қадам (1–20)"]],
  gBlock: [["block_ttl", "Бұғат мерзімі", "секунд (10–86400)"], ["max_blocks", "Бұғаттың ең көп саны", "IP"]],
  gGlobal: [["z_threshold", "z-көрсеткіш табалдырығы", "3,5 ұсынылады", "float"], ["min_pps", "Дабылдың ең аз трафигі", "пакет/с"],
    ["baseline", "Базалық деңгей терезесі", "қадам (10–600)"], ["global_syn_cap", "Төтенше жалпы SYN шегі", "SYN/с"], ["calm_ticks", "Өшіру үшін тыныштық", "секунд"]],
  gNotify: [["site_name", "Хост атауы", "панельде және метрикада", "text"], ["notify_webhook", "Webhook URL", "JSON POST, https://…", "text"],
    ["telegram_token", "Telegram бот токені", "BotFather береді", "password"], ["telegram_chat", "Telegram чат ID", "", "text"],
    ["notify_cooldown", "Қайталау аралығы", "секунд", "int"]],
};
const S = {page: "overview", status: null, series: [], top: [], recent: [], logs: [], blocked: [], cmds: [], cfg: null, hidden: new Set(["syn"]),
  auto: true, range: 300, auth: {required: false, authed: true}, inflight: false, sc: "syn_flood", timer: null, cfgDirty: false, online: true};

/* ---------- API ---------- */
async function api(url, opts = {}) {
  const o = {method: opts.method || "GET", headers: {}, credentials: "same-origin"};
  if (opts.body !== undefined) { o.headers["Content-Type"] = "application/json"; o.body = JSON.stringify(opts.body); }
  const r = await fetch(url, o);
  let d = {}; try { d = await r.json(); } catch (e) { /* бос жауап */ }
  if (r.status === 401) { showLogin(); throw new Error("auth"); }
  if (!r.ok) { const e = new Error(d.error || "Қате орын алды"); e.fields = d.fields; throw e; }
  return d;
}
function toast(msg, bad) {
  const t = document.createElement("div"); t.className = "toast" + (bad ? " bad" : ""); t.textContent = msg;
  $("#toasts").appendChild(t); setTimeout(() => t.remove(), 4200);
}
const fail = e => { if (e.message !== "auth") toast(e.message, true); };

/* ---------- график ---------- */
function niceScale(max) {
  const raw = max / 4, p = Math.pow(10, Math.floor(Math.log10(raw))), f = raw / p;
  const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
  return {step, max: Math.ceil(max / step) * step};
}
function spark(values, color) {
  if (values.length < 2) return "";
  const mx = Math.max(...values, 1), W = 100, H = 30;
  const pts = values.map((v, i) => `${(i * W / (values.length - 1)).toFixed(1)},${(H - 2 - v / mx * (H - 4)).toFixed(1)}`).join(" ");
  return `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.5" vector-effect="non-scaling-stroke"/></svg>`;
}
function drawChart(el, rows, defs, hidden) {
  if (!el._init) {
    el.innerHTML = '<svg></svg><div class="xh"></div><div class="tip"></div>'; el._init = true;
    el.addEventListener("mousemove", ev => hover(el, ev));
    el.addEventListener("mouseleave", () => { $(".xh", el).style.display = "none"; $(".tip", el).style.display = "none"; });
  }
  el._rows = rows; el._defs = defs; el._hidden = hidden;
  const W = el.clientWidth || 800, H = el.clientHeight || 300, m = {l: 48, r: 14, t: 10, b: 24};
  const svg = $("svg", el); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  if (rows.length < 2) { svg.innerHTML = `<text x="${W / 2}" y="${H / 2}" text-anchor="middle" fill="var(--muted)" font-size="13">Деректер жиналуда…</text>`; el._geo = null; return; }
  const vis = defs.filter(d => !hidden.has(d.key));
  const sc = niceScale(Math.max(10, ...rows.flatMap(r => vis.map(d => r[d.key] || 0))));
  const n = rows.length, x = i => m.l + i * (W - m.l - m.r) / (n - 1), y = v => H - m.b - v / sc.max * (H - m.t - m.b);
  let out = "";
  for (let v = 0; v <= sc.max + 1e-9; v += sc.step) {
    out += `<line x1="${m.l}" x2="${W - m.r}" y1="${y(v)}" y2="${y(v)}" stroke="var(--border)"/><text x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end" fill="var(--muted)" font-size="11">${fmt(v)}</text>`;
  }
  for (let i = 0, start = -1; i <= n; i++) {                               // аномалия белгіленген кезеңдер
    const sp = i < n && rows[i].spike;
    if (sp && start < 0) start = i;
    if (!sp && start >= 0) { out += `<rect x="${x(start)}" y="${m.t}" width="${Math.max(x(i - 1) - x(start), 3)}" height="${H - m.t - m.b}" fill="var(--crit)" opacity=".08"/>`; start = -1; }
  }
  const labels = Math.min(6, n);
  for (let k = 0; k < labels; k++) {
    const i = Math.round(k * (n - 1) / (labels - 1)), t = rows[i].t;
    out += `<text x="${x(i)}" y="${H - 6}" text-anchor="${k === 0 ? "start" : k === labels - 1 ? "end" : "middle"}" fill="var(--muted)" font-size="11">${t > 1e9 ? clock(t) : "#" + t}</text>`;
  }
  vis.forEach((d, idx) => {
    const pts = rows.map((r, i) => `${x(i).toFixed(1)},${y(r[d.key] || 0).toFixed(1)}`);
    if (d.area) out += `<path d="M${x(0)},${y(0)} L${pts.join(" L")} L${x(n - 1)},${y(0)}Z" fill="${d.color}" opacity=".10"/>`;
    out += `<polyline points="${pts.join(" ")}" fill="none" stroke="${d.color}" stroke-width="${idx === 0 ? 1.8 : 2}" stroke-linejoin="round"/>`;
  });
  svg.innerHTML = out; el._geo = {m, W, H, x, n};
}
function hover(el, ev) {
  const g = el._geo; if (!g) return;
  const rect = el.getBoundingClientRect(), px = ev.clientX - rect.left;
  const i = Math.max(0, Math.min(g.n - 1, Math.round((px - g.m.l) / ((g.W - g.m.l - g.m.r) / (g.n - 1)))));
  const r = el._rows[i], xh = $(".xh", el), tip = $(".tip", el);
  xh.style.left = g.x(i) + "px"; xh.style.display = "block";
  tip.innerHTML = `<b>${r.t > 1e9 ? clock(r.t) : "қадам " + r.t}${r.spike ? " · аномалия" : ""}</b>` +
    el._defs.filter(d => !el._hidden.has(d.key)).map(d => `<div><span><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${d.color};margin-right:6px"></i>${esc(d.label)}</span><b style="color:var(--text);margin:0">${fmt(r[d.key] || 0)}</b></div>`).join("");
  tip.style.display = "block";
  tip.style.left = Math.min(g.x(i) + 14, g.W - tip.offsetWidth - 4) + "px"; tip.style.top = "14px";
}
const DEFS = [{key: "raw", label: "Кіріс трафик", color: "var(--c-in)"}, {key: "pps", label: "Өткен трафик", color: "var(--c-pass)", area: true},
  {key: "syn", label: "SYN/с", color: "var(--c-syn)"}];

/* ---------- үлестіру ---------- */
function renderOverview() {
  const s = S.status, last = S.series[S.series.length - 1] || {}, cfg = S.cfg || {};
  const hot = s.emergency || s.attack;
  const bn = $("#banner");
  bn.className = "banner " + (!s.running ? "off" : s.emergency ? "crit" : s.attack ? "crit" : "ok");
  const title = !s.running ? "Бақылау тоқтатылған" : s.emergency ? "Таралған шабуыл: төтенше SYN шегі қосулы" : s.attack ? "Трафик аномалиясы анықталды"
    : s.blocked ? `Жүйе қалыпты · ${s.blocked} IP бұғатталған` : "Жүйе қалыпты";
  const sub = !s.running ? "Деректер жиналмайды." : `Кіріс ${fmt(last.raw)} пакет/с · бірегей көз ${fmt(last.unique)} · бұғатталған IP ${s.blocked}${hot ? ` · z = ${last.z}` : ""}`;
  bn.innerHTML = `<div><b>${esc(title)}</b><span>${esc(sub)}</span></div><button class="btn sm" id="engBtn">${s.running ? "Тоқтату" : "Іске қосу"}</button>`;
  $("#engBtn").onclick = () => api("/api/engine", {method: "POST", body: {action: s.running ? "stop" : "start"}}).then(tick).catch(fail);
  const tail = k => S.series.slice(-60).map(r => r[k] || 0);
  const kp = [
    ["Кіріс трафик", fmt(last.raw), `z = ${last.z ?? 0}`, tail("raw"), "var(--c-in)", hot ? "crit" : ""],
    ["Өткен трафик", fmt(last.pps), last.dropped ? `тасталды: ${fmt(last.dropped)}/с` : "брандмауэрден кейін", tail("pps"), "var(--c-pass)", ""],
    ["SYN / с", fmt(last.syn), cfg.syn_per_ip ? `бір IP үшін шек: ${fmt(cfg.syn_per_ip)}/с` : "", tail("syn"), "var(--c-syn)", ""],
    ["Бірегей көздер", fmt(last.unique), "соңғы өлшемде", tail("unique"), "var(--c-icmp)", ""],
    ["Бұғатталған IP", fmt(s.blocked), `барлығы: ${fmt((s.stats || {}).blocked || 0)}`, tail("blocked"), "var(--crit)", s.blocked ? "crit" : ""]];
  $("#kpis").innerHTML = kp.map(([l, v, sb, sp, c, cls]) => `<div class="kpi ${cls}"><span class="l">${l}</span><span class="v">${v}</span><span class="s">${esc(sb)}</span>${spark(sp, c)}</div>`).join("");
  $("#legend").innerHTML = DEFS.map(d => `<button data-k="${d.key}" class="${S.hidden.has(d.key) ? "off" : ""}"><i style="background:${d.color}"></i>${esc(d.label)}</button>`).join("");
  $$("#legend button").forEach(b => b.onclick = () => { S.hidden.has(b.dataset.k) ? S.hidden.delete(b.dataset.k) : S.hidden.add(b.dataset.k); renderOverview(); });
  drawChart($("#chartMain"), S.series, DEFS, S.hidden);
  // ең белсенді көздер
  const top = S.top || [], mx = Math.max(1, ...top.map(t => t.pkts)), lim = cfg.pps_per_ip || 1e9;
  $("#topNote").textContent = top.length ? "соңғы өлшем бойынша" : "";
  $("#top").innerHTML = top.length ? `<table><thead><tr><th>IP-мекенжай</th><th>Пакет/с</th><th class="r">SYN</th><th class="r">UDP</th><th class="r">ICMP</th><th class="r">Қосылым</th><th>Күй</th><th></th></tr></thead><tbody>` +
    top.map(t => `<tr><td class="mono">${esc(t.ip)}</td><td><span class="pk"><span class="num">${fmt(t.pkts)}</span><span class="bar-s" style="width:${Math.max(2, t.pkts / mx * 56)}px"></span></span></td><td class="r">${fmt(t.syn)}</td><td class="r">${fmt(t.udp)}</td><td class="r">${fmt(t.icmp)}</td><td class="r">${fmt(t.conns)}</td>` +
      `<td>${t.blocked ? '<span class="badge crit">Бұғатталған</span>' : t.pkts > lim ? '<span class="badge warn">Шектен асты</span>' : '<span class="badge ok">Қалыпты</span>'}</td>` +
      `<td>${t.blocked ? "" : `<button class="btn sm danger" data-block="${esc(t.ip)}">Бұғаттау</button>`}</td></tr>`).join("") + "</tbody></table>" : '<div class="empty">Деректер әзірге жоқ</div>';
  $$("[data-block]").forEach(b => b.onclick = () => blockIp(b.dataset.block));
  // протоколдар
  const tot = last.pps || 0, parts = [["SYN", last.syn || 0, "var(--c-syn)"], ["UDP", last.udp || 0, "var(--c-udp)"], ["ICMP", last.icmp || 0, "var(--c-icmp)"]];
  parts.push(["Басқа", Math.max(0, tot - parts.reduce((a, p) => a + p[1], 0)), "var(--c-other)"]);
  $("#mix").innerHTML = tot ? `<div class="mix-bar">${parts.map(p => `<span style="width:${p[1] / tot * 100}%;background:${p[2]}"></span>`).join("")}</div><div class="mix-list">` +
    parts.map(p => `<div><span><i style="background:${p[2]}"></i>${p[0]}</span><span class="num">${fmt(p[1])} · ${(p[1] / tot * 100).toFixed(1).replace(".", ",")} %</span></div>`).join("") + "</div>" : '<div class="empty">Трафик жоқ</div>';
  $("#sysinfo").innerHTML = [["Дереккөз", SOURCE[s.source] || s.source], ["Брандмауэр", s.backend + (s.real ? " · нақты режим" : " · dry-run")],
    ["Өлшеу қадамы", `${s.interval || 1} с`], ["IP шектеулері", s.limits_on ? "қосулы" : "өшірулі"], ["Хабарландыру", s.notify ? "бапталған" : "бапталмаған"], ["Қадам", fmt(s.tick)]]
    .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("");
  $("#recent").innerHTML = eventsTable((S.recent || []).slice(0, 8));
}
function eventsTable(rows) {
  return rows.length ? `<table><thead><tr><th>Уақыт</th><th>Деңгей</th><th>Түрі</th><th>IP</th><th>Хабарлама</th></tr></thead><tbody>` +
    rows.map(r => `<tr><td class="num" style="white-space:nowrap">${esc(r.ts)}</td><td><span class="badge ${esc(r.level)}">${esc(r.level)}</span></td><td>${esc(KIND[r.kind] || r.kind)}</td><td class="mono">${esc(r.ip || "–")}</td><td>${esc(r.msg)}</td></tr>`).join("") + "</tbody></table>"
    : '<div class="empty">Оқиға жоқ</div>';
}
function renderEvents() { $("#evTable").innerHTML = eventsTable(S.logs || []); $("#evCount").textContent = `${(S.logs || []).length} жазба`; }
function renderBlocked() {
  const rows = S.blocked || [], now = Date.now() / 1000;
  $("#blTable").innerHTML = rows.length ? `<table><thead><tr><th>IP-мекенжай</th><th>Түрі</th><th>Себебі</th><th>Бұғатталды</th><th class="r">Қалған уақыт</th><th></th></tr></thead><tbody>` +
    rows.sort((a, b) => b.ts - a.ts).map(r => `<tr><td class="mono">${esc(r.ip)}</td><td><span class="badge">${esc(r.kind)}</span></td><td>${esc(r.reason)}</td><td class="num">${clock(r.ts)}</td><td class="r">${remain(r.expires - now)}</td><td class="r"><button class="btn sm" data-unblock="${esc(r.ip)}">Бұғатты алу</button></td></tr>`).join("") + "</tbody></table>"
    : '<div class="empty">Бұғатталған IP жоқ</div>';
  $$("[data-unblock]").forEach(b => b.onclick = () => { if (confirm(`${b.dataset.unblock} мекенжайының бұғатын алу керек пе?`)) api("/api/unblock", {method: "POST", body: {ip: b.dataset.unblock}}).then(() => { toast("Бұғат алынды"); tick(); }).catch(fail); });
}
function renderRules() {
  const s = S.status, c = S.cfgpub || S.cfg || {};
  $("#limList").innerHTML = [["SYN (hashlimit, srcip)", `${fmt(c.syn_per_ip)} пакет/с`], ["UDP (hashlimit, srcip)", `${fmt(c.udp_per_ip)} пакет/с`], ["ICMP echo (hashlimit, srcip)", `${fmt(c.icmp_per_ip)} пакет/с`], ["Қосылым (connlimit, /32)", `${fmt(c.conn_per_ip)} қосылым`]]
    .map(([a, b]) => `<tr><td>${a}</td><td class="r">${b}</td></tr>`).join("");
  const lc = $("#limChip"); lc.className = "chip " + (s.limits_on ? "ok" : ""); $("span", lc).textContent = s.limits_on ? "қосулы" : "өшірулі";
  const ec = $("#emChip"); ec.className = "chip " + (s.emergency ? "crit" : ""); $("span", ec).textContent = s.emergency ? "қосулы" : "өшірулі";
  $("#emInfo").innerHTML = [["Жалпы SYN шегі", `${fmt(c.global_syn_cap)} SYN/с`], ["Қосу шарты", `z > ${c.z_threshold}, ≥ ${fmt(c.min_pps)} пакет/с`], ["Өшіру", `${fmt(c.calm_ticks)} с тыныштықтан кейін`]]
    .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("");
  $("#fwInfo").textContent = `${s.backend} · ${s.real ? "нақты режим" : "dry-run: командалар орындалмайды"}`;
  $("#cmds").textContent = (S.cmds || []).join("\n") || "Әзірге команда жоқ.";
}

/* ---------- баптаулар ---------- */
function buildForm() {
  for (const [id, rows] of Object.entries(SCHEMA)) {
    $("#" + id).innerHTML = rows.map(([k, l, h, t]) => `<div class="field" data-f="${k}"><label for="f_${k}">${l}</label><input id="f_${k}" name="${k}" type="${t === "password" ? "password" : t === "text" ? "text" : "number"}" ${t === "float" ? 'step="0.1"' : t === "text" || t === "password" ? "" : 'step="1"'} autocomplete="off"><span class="hint">${esc(h)}</span><span class="ferr" data-for="${k}"></span></div>`).join("");
  }
  $("#cfgForm").addEventListener("input", () => { S.cfgDirty = true; $("#cfgMsg").textContent = ""; });
}
async function loadConfig() {
  try { S.cfgpub = await api("/api/config"); } catch (e) { return fail(e); }
  if (S.cfgDirty) return;
  for (const k of Object.keys(S.cfgpub)) { const el = $(`[name="${k}"]`); if (!el) continue; el.value = k === "whitelist" ? S.cfgpub[k].join("\n") : S.cfgpub[k]; }
  $$(".field").forEach(f => f.classList.remove("bad")); $$(".ferr").forEach(f => f.textContent = "");
}
async function saveConfig(ev) {
  ev.preventDefault();
  const body = {};
  $$("#cfgForm [name]").forEach(el => { body[el.name] = el.name === "whitelist" ? el.value.split("\n").map(x => x.trim()).filter(Boolean) : el.value; });
  $$(".field").forEach(f => f.classList.remove("bad")); $$(".ferr").forEach(f => f.textContent = "");
  const msg = $("#cfgMsg"); msg.className = "msg";
  try {
    const d = await api("/api/config", {method: "POST", body});
    S.cfgDirty = false; msg.className = "msg ok"; msg.textContent = d.changed && d.changed.length ? `Сақталды: ${d.changed.length} параметр өзгерді` : "Өзгеріс жоқ";
    if (d.warning) toast(d.warning, true);
    await loadConfig(); tick();
  } catch (e) {
    msg.className = "msg bad"; msg.textContent = e.fields ? "Қателерді түзетіңіз" : e.message;
    for (const [k, v] of Object.entries(e.fields || {})) { const f = $(`.field[data-f="${k}"]`) || $(`[data-for="${k}"]`)?.closest(".field"); if (f) f.classList.add("bad"); const s = $(`[data-for="${k}"]`); if (s) s.textContent = v; }
  }
}

/* ---------- әрекеттер ---------- */
function blockIp(ip, reason) {
  if (!confirm(`${ip} мекенжайын бұғаттау керек пе?`)) return;
  api("/api/block", {method: "POST", body: {ip, reason}}).then(() => { toast(`${ip} бұғатталды`); tick(); }).catch(fail);
}
function buildSandbox() {
  $("#scList").innerHTML = SCEN.map(([k, n, d, r]) => `<div class="sc ${k === S.sc ? "sel" : ""}" data-sc="${k}" role="button" tabindex="0"><b>${n}</b><span>${d}</span><span class="tag">күтілетін нәтиже: ${r}</span></div>`).join("");
  $$(".sc").forEach(el => { const pick = () => { S.sc = el.dataset.sc; buildSandbox(); }; el.onclick = pick; el.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } }; });
}

/* ---------- цикл ---------- */
function renderHeader() {
  const s = S.status, chip = $("#chip");
  const [cls, txt] = !s.running ? ["", "Тоқтатылған"] : s.emergency ? ["crit", "Төтенше шектеу"] : s.attack ? ["crit", "Шабуыл анықталды"] : ["ok", "Қалыпты"];
  chip.className = "chip " + cls; $("span", chip).textContent = S.online ? txt : "Байланыс жоқ";
  if (!S.online) chip.className = "chip warn";
  $("#siteName").textContent = s.site; $("#ver").textContent = "v" + s.version;
  const u = s.uptime; $("#uptime").textContent = u >= 3600 ? `${Math.floor(u / 3600)} сағ ${Math.floor(u % 3600 / 60)} мин` : `${Math.floor(u / 60)} мин ${u % 60} с`;
  const nb = $("#navBlocked"); nb.textContent = s.blocked; nb.classList.toggle("on", s.blocked > 0);
  $("#navSandbox").hidden = s.source !== "sim"; document.title = (s.attack || s.emergency ? "⚠ " : "") + "DDoS Guard · " + s.site;
}
function render() {
  renderHeader();
  ({overview: renderOverview, events: renderEvents, blocked: renderBlocked, rules: renderRules}[S.page] || (() => {}))();
}
const evQuery = () => new URLSearchParams({limit: 300, level: $("#fLevel").value, kind: $("#fKind").value, ip: $("#fIp").value.trim(), q: $("#fQ").value.trim()}).toString();
async function tick() {
  if (S.inflight) return;
  S.inflight = true;
  try {
    const p = S.page, jobs = {status: api("/api/status"), series: api("/api/series?n=" + S.range)};
    if (p === "overview") { jobs.top = api("/api/top"); jobs.recent = api("/api/logs?limit=8"); }
    if (p === "events") jobs.logs = api("/api/logs?" + evQuery());
    if (p === "blocked") jobs.blocked = api("/api/blocked");
    if (p === "rules") { jobs.cmds = api("/api/commands"); jobs.cfgpub = api("/api/config"); }
    const keys = Object.keys(jobs), vals = await Promise.all(keys.map(k => jobs[k]));
    keys.forEach((k, i) => S[k] = vals[i]);
    S.online = true; render();
  } catch (e) {
    if (e.message !== "auth") { S.online = false; if (S.status) renderHeader(); }
  } finally { S.inflight = false; }
}
function route() {
  let p = (location.hash || "#overview").slice(1);
  if (!PAGES[p]) p = "overview";
  if (p === "sandbox" && S.status && S.status.source !== "sim") p = "overview";
  S.page = p;
  $$(".page").forEach(el => el.hidden = el.id !== "p-" + p);
  $$("nav a").forEach(a => a.classList.toggle("active", a.dataset.page === p));
  $("#title").textContent = PAGES[p]; $("#rangeWrap").style.display = p === "overview" ? "" : "none";
  $("#side").classList.remove("open");
  if (p === "settings") loadConfig();
  tick();
}
function showLogin() { stop(); $("#app").hidden = true; $("#login").hidden = false; setTimeout(() => $("#pw").focus(), 0); }
function startApp() {
  $("#login").hidden = true; $("#app").hidden = false; $("#logout").hidden = !S.auth.required;
  api("/api/config").then(c => { S.cfg = c; S.cfgpub = c; }).catch(() => {}).finally(route);
  stop(); S.timer = setInterval(() => { if (S.auto && !document.hidden) tick(); }, 1500);
}
function stop() { if (S.timer) { clearInterval(S.timer); S.timer = null; } }

/* ---------- іске қосу ---------- */
function bind() {
  buildForm(); buildSandbox();
  $("#cfgForm").addEventListener("submit", saveConfig);
  $("#notifyTest").onclick = () => api("/api/notify/test", {method: "POST", body: {}}).then(() => toast("Сынақ хабарламасы жіберілді")).catch(fail);
  $("#limOn").onclick = () => api("/api/limits", {method: "POST", body: {on: true}}).then(tick).catch(fail);
  $("#limOff").onclick = () => api("/api/limits", {method: "POST", body: {on: false}}).then(tick).catch(fail);
  $("#bAdd").onclick = () => { const ip = $("#bIp").value.trim(); if (!ip) return; if (!confirm(`${ip} мекенжайын бұғаттау керек пе?`)) return;
    api("/api/block", {method: "POST", body: {ip, reason: $("#bReason").value.trim() || undefined}}).then(() => { $("#bIp").value = ""; $("#bReason").value = ""; toast("IP бұғатталды"); tick(); }).catch(fail); };
  $("#scRun").onclick = () => api("/api/scenario", {method: "POST", body: {scenario: S.sc, duration: +$("#scDur").value}}).then(() => { toast("Сценарий іске қосылды"); location.hash = "#overview"; }).catch(fail);
  let deb; ["fLevel", "fKind", "fIp", "fQ"].forEach(id => $("#" + id).addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(tick, 250); }));
  $("#range").onchange = e => { S.range = +e.target.value; tick(); };
  $("#auto").onclick = e => { S.auto = !S.auto; e.target.textContent = "Автожаңарту: " + (S.auto ? "қосулы" : "өшірулі"); e.target.setAttribute("aria-pressed", S.auto); };
  $("#theme").onclick = () => { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = t; try { localStorage.setItem("ddg-theme", t); } catch (e) { /* жеке режим */ } themeLabel(); if (S.series.length) render(); };
  $("#menu").onclick = () => $("#side").classList.toggle("open");
  $("#logout").onclick = () => api("/api/logout", {method: "POST", body: {}}).finally(showLogin);
  $("#loginForm").addEventListener("submit", async ev => {
    ev.preventDefault(); $("#loginErr").textContent = "";
    const r = await fetch("/api/login", {method: "POST", headers: {"Content-Type": "application/json"}, credentials: "same-origin", body: JSON.stringify({password: $("#pw").value})});
    const d = await r.json().catch(() => ({}));
    if (r.ok) { S.auth.authed = true; $("#pw").value = ""; startApp(); } else $("#loginErr").textContent = d.error || "Қате";
  });
  window.addEventListener("hashchange", route);
  let rs; window.addEventListener("resize", () => { clearTimeout(rs); rs = setTimeout(() => { if (S.page === "overview" && S.series.length) drawChart($("#chartMain"), S.series, DEFS, S.hidden); }, 120); });
  themeLabel();
}
function themeLabel() { $("#theme").textContent = document.documentElement.dataset.theme === "dark" ? "Жарық тақырып" : "Қараңғы тақырып"; }
(async function init() {
  bind();
  try {
    S.auth = await (await fetch("/api/auth", {credentials: "same-origin"})).json();
    $("#loginSite").textContent = S.auth.site || "Жүйеге кіру";
    if (S.auth.required && !S.auth.authed) showLogin(); else startApp();
  } catch (e) { toast("Серверге қосылу мүмкін болмады", true); }
})();

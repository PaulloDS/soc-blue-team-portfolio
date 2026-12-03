#!/usr/bin/env python3
"""Monta dashboards HTML de DEMONSTRAÇÃO a partir dos resultados reais da avaliação
(demo/sample-events.ndjson + demo/alerts-demo.json) e, se o Playwright estiver disponível,
exporta PNGs para assets/screenshots/.

Os dashboards são renderizações próprias do lab, claramente marcadas como demonstração com
dados de exemplo. NÃO imitam a marca do Kibana nem se passam por captura de instância real.

Uso:  python3 demo/build_dashboards.py
"""
from __future__ import annotations
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
EVENTS = HERE / "sample-events.ndjson"
ALERTS = HERE / "alerts-demo.json"
SHOTS = ROOT / "assets" / "screenshots"
SHOTS.mkdir(parents=True, exist_ok=True)

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,Arial,sans-serif;background:#0d1117;color:#e6edf3;padding:0}
.banner{background:repeating-linear-gradient(45deg,#3d2b00,#3d2b00 12px,#443100 12px,#443100 24px);
  color:#ffd666;font-size:13px;font-weight:600;padding:8px 20px;letter-spacing:.3px;
  border-bottom:1px solid #6b5200}
.top{display:flex;align-items:center;gap:12px;padding:14px 20px;background:#161b22;border-bottom:1px solid #30363d}
.logo{width:26px;height:26px;border-radius:6px;background:linear-gradient(135deg,#2e7d32,#1f6feb)}
.top h1{font-size:16px;font-weight:600}
.top .sub{color:#8b949e;font-size:12px;margin-left:auto}
.wrap{padding:20px;display:grid;gap:16px}
.row{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px}
.kpi .n{font-size:30px;font-weight:700}
.kpi .l{color:#8b949e;font-size:12px;margin-top:4px}
.kpi.green .n{color:#3fb950}.kpi.blue .n{color:#58a6ff}.kpi.amber .n{color:#d29922}.kpi.red .n{color:#f85149}
h2{font-size:13px;color:#8b949e;text-transform:uppercase;letter-spacing:.5px;margin-bottom:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:#8b949e;font-weight:600;padding:8px 10px;border-bottom:1px solid #30363d}
td{padding:8px 10px;border-bottom:1px solid #21262d;font-family:'Cascadia Code',Consolas,monospace;font-size:12px}
.sev-high{color:#f85149;font-weight:700}.sev-med{color:#d29922;font-weight:700}
.pill{display:inline-block;padding:2px 8px;border-radius:20px;font-size:11px;background:#1f6feb22;color:#58a6ff;border:1px solid #1f6feb55}
.bar{height:22px;background:#1f6feb;border-radius:4px;display:flex;align-items:center;justify-content:flex-end;padding-right:8px;color:#fff;font-size:11px;font-weight:600;min-width:28px}
.bar.g{background:#2ea043}
.barrow{display:grid;grid-template-columns:150px 1fr;gap:10px;align-items:center;margin-bottom:8px}
.barrow .lab{font-size:12px;color:#c9d1d9;font-family:monospace}
.foot{color:#6e7681;font-size:11px;padding:0 20px 20px}
"""

BANNER = ("⚠ DEMONSTRAÇÃO · dados de exemplo (seed) · renderização do próprio lab · "
          "NÃO é captura de uma instância Kibana ao vivo")


def load():
    events = [json.loads(l) for l in EVENTS.read_text(encoding="utf-8").splitlines() if l.strip()]
    alerts = json.loads(ALERTS.read_text(encoding="utf-8"))
    return events, alerts


def page(title, body):
    return f"""<!doctype html><html lang="pt-br"><head><meta charset="utf-8">
<title>{title}</title><style>{CSS}</style></head><body>
<div class="banner">{BANNER}</div>
<div class="top"><div class="logo"></div><h1>ETH-Lab · {title}</h1>
<span class="sub">data view: winlogbeat-* · período: últimos 15 min (exemplo)</span></div>
{body}
<div class="foot">ETH-Lab — Elastic Threat Hunting &amp; Detection Engineering Lab · gerado por demo/build_dashboards.py sobre dados sintéticos</div>
</body></html>"""


def hunting_dashboard(events):
    by_tech = {}
    for e in events:
        by_tech[e.get("_demo_technique", "?")] = by_tech.get(e.get("_demo_technique", "?"), 0) + 1
    mx = max(by_tech.values())
    bars = ""
    for tech, n in sorted(by_tech.items(), key=lambda kv: -kv[1]):
        w = int(100 * n / mx)
        cls = "g" if tech == "benign" else ""
        bars += f'<div class="barrow"><span class="lab">{tech}</span><div class="bar {cls}" style="width:{w}%">{n}</div></div>'

    rows = ""
    for e in events:
        name = e.get("process", {}).get("name", "") or f"EventID {e.get('event',{}).get('code','')}"
        cl = e.get("process", {}).get("command_line", "")
        if not cl:
            cl = e.get("registry", {}).get("path", "") or e.get("winlog", {}).get("event_data", {}).get("TargetImage", "")
        cl = (cl[:72] + "…") if len(cl) > 73 else cl
        tech = e.get("_demo_technique", "")
        rows += (f"<tr><td>{e['@timestamp']}</td><td>{name}</td><td>{cl}</td>"
                 f"<td><span class='pill'>{tech}</span></td></tr>")

    body = f"""<div class="wrap">
<div class="row">
<div class="card kpi blue"><div class="n">{len(events)}</div><div class="l">eventos (amostra)</div></div>
<div class="card kpi green"><div class="n">{len([e for e in events if e.get('_demo_technique')=='benign'])}</div><div class="l">ruído benigno</div></div>
<div class="card kpi amber"><div class="n">{len(set(e.get('_demo_technique') for e in events))-1}</div><div class="l">técnicas presentes</div></div>
<div class="card kpi blue"><div class="n">1</div><div class="l">host (VITIMA01)</div></div>
</div>
<div class="card"><h2>Eventos por técnica (hunting / stacking)</h2>{bars}</div>
<div class="card"><h2>Discover — amostra de eventos</h2>
<table><thead><tr><th>@timestamp</th><th>processo / evento</th><th>linha de comando / alvo</th><th>técnica</th></tr></thead>
<tbody>{rows}</tbody></table></div>
</div>"""
    return page("Threat Hunting (Discover)", body)


def detections_dashboard(events, alerts):
    meta = {}
    for p in (ROOT / "detections" / "elastic").glob("*.json"):
        r = json.loads(p.read_text(encoding="utf-8"))
        meta[r["rule_id"]] = (r["name"], r["severity"], r["threat"][0]["technique"][0]["id"])
    total = len(meta)
    matched = len({a["rule_id"] for a in alerts})

    rows = ""
    for a in sorted(alerts, key=lambda x: x["technique"]):
        name, sev, tech = meta[a["rule_id"]]
        sc = "sev-high" if sev == "high" else "sev-med"
        rows += (f"<tr><td>{a['timestamp']}</td><td>{name}</td><td>{tech}</td>"
                 f"<td class='{sc}'>{sev.upper()}</td></tr>")

    body = f"""<div class="wrap">
<div class="row">
<div class="card kpi green"><div class="n">{matched}/{total}</div><div class="l">regras que dispararam</div></div>
<div class="card kpi blue"><div class="n">{len(alerts)}</div><div class="l">alertas</div></div>
<div class="card kpi red"><div class="n">{len([a for a in alerts if meta[a['rule_id']][1]=='high'])}</div><div class="l">severidade alta</div></div>
<div class="card kpi amber"><div class="n">100%</div><div class="l">cobertura (amostra)</div></div>
</div>
<div class="card"><h2>Alertas do Detection Engine (amostra) — por técnica ATT&amp;CK</h2>
<table><thead><tr><th>@timestamp</th><th>regra</th><th>técnica</th><th>severidade</th></tr></thead>
<tbody>{rows}</tbody></table></div>
</div>"""
    return page("Detection Engine — Alertas", body)


def main() -> None:
    events, alerts = load()
    pages = {
        "dashboard-hunting.html": hunting_dashboard(events),
        "dashboard-detections.html": detections_dashboard(events, alerts),
    }
    for fname, html in pages.items():
        (HERE / fname).write_text(html, encoding="utf-8")
        print(f"escrito: demo/{fname}")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright ausente — PNGs não gerados (HTML disponível em demo/).")
        return

    shots = {
        "dashboard-hunting.html": "01-hunting-discover.png",
        "dashboard-detections.html": "02-detection-engine-alertas.png",
    }
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        pg = browser.new_page(viewport={"width": 1280, "height": 900}, device_scale_factor=2)
        for src, png in shots.items():
            pg.goto((HERE / src).as_uri())
            pg.wait_for_timeout(300)
            pg.screenshot(path=str(SHOTS / png), full_page=True)
            print(f"PNG: assets/screenshots/{png}")
        browser.close()


if __name__ == "__main__":
    main()

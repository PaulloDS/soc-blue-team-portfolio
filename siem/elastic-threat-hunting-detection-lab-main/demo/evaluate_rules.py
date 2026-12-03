#!/usr/bin/env python3
"""Avalia a lógica das regras de detecção contra os eventos de EXEMPLO (seed) e gera um
relatório de cobertura de DEMONSTRAÇÃO.

HONESTIDADE: este avaliador é um matcher leve que reproduz os PREDICADOS de cada regra
(aproximação da query KQL/EQL) sobre dados sintéticos. Ele NÃO é o Elastic Detection Engine
e NÃO mede tempo de detecção (MTTD) — isso só se mede numa execução real do Detection Engine
(ver tools/measure_coverage.py). Serve para: validar que as regras casam com a telemetria
esperada e ilustrar o fluxo hunting → detecção.

Uso:  python3 demo/seed_events.py && python3 demo/evaluate_rules.py
Saída: demo/coverage-demo.md e demo/alerts-demo.json
"""
from __future__ import annotations
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
EVENTS = HERE / "sample-events.ndjson"
RULES_DIR = ROOT / "detections" / "elastic"
OUT_MD = HERE / "coverage-demo.md"
OUT_JSON = HERE / "alerts-demo.json"


def g(ev: dict, path: str):
    """Acessa campo aninhado por 'a.b.c'. Retorna '' se ausente."""
    cur = ev
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return ""
    return cur if cur is not None else ""


# Predicados que reproduzem a intenção de cada regra Elastic (por rule_id).
def p_powershell(ev):
    name = str(g(ev, "process.name")).lower()
    cl = str(g(ev, "process.command_line")).lower()
    return name in ("powershell.exe", "pwsh.exe") and any(f in cl for f in ("-enc", "-ec ", "encodedcommand"))

def p_certutil(ev):
    name = str(g(ev, "process.name")).lower()
    cl = str(g(ev, "process.command_line")).lower()
    return name == "certutil.exe" and ("urlcache" in cl or "verifyctl" in cl) and ("http:" in cl or "ftp:" in cl)

def p_runkey(ev):
    path = str(g(ev, "registry.path"))
    data = " ".join(g(ev, "registry.data.strings")) if isinstance(g(ev, "registry.data.strings"), list) else ""
    hit = ("\\CurrentVersion\\Run\\" in path or "\\CurrentVersion\\RunOnce\\" in path)
    known_good = "Program Files" in data
    return hit and not known_good

def p_schtasks(ev):
    return str(g(ev, "process.name")).lower() == "schtasks.exe" and "/create" in str(g(ev, "process.command_line")).lower()

def p_lsass(ev):
    if str(g(ev, "event.code")) != "10":
        return False
    tgt = str(g(ev, "winlog.event_data.TargetImage")).lower()
    acc = str(g(ev, "winlog.event_data.GrantedAccess")).lower()
    src = str(g(ev, "winlog.event_data.SourceImage")).lower()
    good = any(src.endswith(x) for x in ("msmpeng.exe", "wmiprvse.exe", "taskmgr.exe"))
    return tgt.endswith("lsass.exe") and acc in ("0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff") and not good

def p_defender(ev):
    cl = str(g(ev, "process.command_line"))
    return ("Add-MpPreference" in cl or "Set-MpPreference" in cl) and "Exclusion" in cl

def p_clearlog(ev):
    code = str(g(ev, "event.code"))
    cl = str(g(ev, "process.command_line")).lower()
    return code in ("1102", "104") or ("wevtutil" in cl and " cl " in cl) or "clear-eventlog" in cl


SINGLE = {
    "eth-t1059-001-powershell-encoded": p_powershell,
    "eth-t1105-certutil-download": p_certutil,
    "eth-t1547-001-run-key": p_runkey,
    "eth-t1053-005-schtasks": p_schtasks,
    "eth-t1003-001-lsass-access": p_lsass,
    "eth-t1562-001-defender-exclusion": p_defender,
    "eth-t1070-001-clear-eventlog": p_clearlog,
}


def eval_sequence_admin(events):
    """EQL de sequência: 4720 seguido de 4732 (grupo admin) em <= 5 min, mesmo host."""
    import datetime as dt
    created = [e for e in events if str(g(e, "event.code")) == "4720"]
    added = [e for e in events if str(g(e, "event.code")) == "4732"
             and "admin" in str(g(e, "winlog.event_data.TargetUserName")).lower()]
    for c in created:
        tc = dt.datetime.fromisoformat(c["@timestamp"].replace("Z", "+00:00"))
        for a in added:
            ta = dt.datetime.fromisoformat(a["@timestamp"].replace("Z", "+00:00"))
            if 0 <= (ta - tc).total_seconds() <= 300 and g(c, "host.name") == g(a, "host.name"):
                return [c, a]
    return []


def load_events():
    return [json.loads(l) for l in EVENTS.read_text(encoding="utf-8").splitlines() if l.strip()]


def load_rule_meta():
    meta = {}
    for p in RULES_DIR.glob("*.json"):
        r = json.loads(p.read_text(encoding="utf-8"))
        meta[r["rule_id"]] = {
            "name": r["name"],
            "tech": r["threat"][0]["technique"][0]["id"],
        }
    return meta


def main() -> None:
    events = load_events()
    meta = load_rule_meta()
    alerts = []

    for rid, pred in SINGLE.items():
        matched = [e for e in events if pred(e)]
        for e in matched:
            alerts.append({"rule_id": rid, "technique": meta[rid]["tech"],
                           "timestamp": e["@timestamp"]})

    seq = eval_sequence_admin(events)
    if seq:
        rid = "eth-t1136-001-local-admin-created"
        alerts.append({"rule_id": rid, "technique": meta[rid]["tech"],
                       "timestamp": seq[-1]["@timestamp"]})

    OUT_JSON.write_text(json.dumps(alerts, indent=2, ensure_ascii=False), encoding="utf-8")

    detected_rules = {a["rule_id"] for a in alerts}
    total_rules = len(meta)
    pct = 100 * len(detected_rules) / total_rules if total_rules else 0

    lines = [
        "# Relatório de cobertura — DEMONSTRAÇÃO (dados de exemplo)",
        "",
        "> ⚠️ **Dados sintéticos.** Gerado por `demo/evaluate_rules.py` sobre os eventos de",
        "> `demo/sample-events.ndjson`. Reproduz os predicados das regras (aproximação da query),",
        "> **não** é o Elastic Detection Engine. MTTD real só se mede numa execução ao vivo",
        "> (ver `tools/measure_coverage.py`).",
        "",
        f"- Regras avaliadas: **{total_rules}**",
        f"- Regras que casaram com a telemetria de exemplo: **{len(detected_rules)}** ({pct:.0f}%)",
        f"- Alertas gerados na demo: **{len(alerts)}**",
        "",
        "| Regra | Técnica | Casou? | Alertas |",
        "|---|---|---|---|",
    ]
    for rid, m in sorted(meta.items(), key=lambda kv: kv[1]["tech"]):
        n = sum(1 for a in alerts if a["rule_id"] == rid)
        lines.append(f"| `{rid}` | {m['tech']} | {'✅' if rid in detected_rules else '❌'} | {n} |")

    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Demo: {len(alerts)} alertas, {len(detected_rules)}/{total_rules} regras casaram.")
    print(f"Escrito: {OUT_MD.name}, {OUT_JSON.name}")


if __name__ == "__main__":
    main()

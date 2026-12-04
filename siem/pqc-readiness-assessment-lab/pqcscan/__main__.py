"""CLI do pqcscan.

  python -m pqcscan discover --scenario baseline      # inventário (+ ingere results/<cenário>/raw)
  python -m pqcscan assess   --scenario baseline      # achados + matriz
  python -m pqcscan cbom     --scenario baseline      # CycloneDX 1.6
  python -m pqcscan scan     --scenario baseline      # discover + assess + cbom
  python -m pqcscan report                            # relatórios finais (precisa dos dois cenários)

Variável OPENSSL_BIN: binário OpenSSL usado nas sondas (use >= 3.5 para enxergar ML-KEM).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import cbom, discover, report, risk, validate

ROOT = Path(__file__).resolve().parent.parent
RESULTS, REPORTS = ROOT / "results", ROOT / "reports"
LABEL = {"baseline": "baseline", "remediated": "remediado"}


def _load(p: Path) -> dict:
    if not p.exists():
        sys.exit(f"[!] arquivo ausente: {p.relative_to(ROOT)} — rode as etapas anteriores")
    return json.loads(p.read_text())


def _dump(obj, p: Path):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str))
    print(f"[+] {p.relative_to(ROOT)}")


def cmd_discover(a):
    print(f"[*] Discovery — cenário {a.scenario}")
    inv = discover.run(ROOT / a.assets, a.scenario, ROOT, RESULTS / a.scenario / "raw")
    _dump(inv, RESULTS / a.scenario / "inventory.json")


def cmd_assess(a):
    inv = _load(RESULTS / a.scenario / "inventory.json")
    if a.crqc_horizon:
        inv["crqc_horizon_years"] = a.crqc_horizon
    res = risk.assess(inv)
    s = res["summary"]
    print(f"[*] Assessment — {s['total_findings']} achados, score {s['total_score']}, {s['by_level']}")
    _dump(res, RESULTS / a.scenario / "assessment.json")


def cmd_cbom(a):
    _dump(cbom.build(_load(RESULTS / a.scenario / "inventory.json")), REPORTS / f"cbom-{LABEL[a.scenario]}.json")


def cmd_scan(a):
    cmd_discover(a)
    cmd_assess(a)
    cmd_cbom(a)


def cmd_report(a):
    from . import charts
    ib, ab = _load(RESULTS / "baseline/inventory.json"), _load(RESULTS / "baseline/assessment.json")
    ir, ar = _load(RESULTS / "remediated/inventory.json"), _load(RESULTS / "remediated/assessment.json")
    val = validate.compare(ib, ir, ab, ar)
    _dump(val, RESULTS / "validation.json")
    (REPORTS / "img").mkdir(parents=True, exist_ok=True)
    for scen, inv, ass in (("baseline", ib, ab), ("remediated", ir, ar)):
        (REPORTS / f"inventario-{LABEL[scen]}.md").write_text(report.inventory_md(inv))
        report.findings_csv(ass, REPORTS / f"achados-{LABEL[scen]}.csv")
    (REPORTS / "matriz-de-riscos.md").write_text(
        "# Matriz de riscos\n\nRisco = Probabilidade × Impacto (1–5). Células = nº de achados.\n\n"
        "## Baseline\n\n" + report.matrix_md(ab) + "\n\n" + report.findings_table(ab) +
        "\n\n## Pós-remediação\n\n" + report.matrix_md(ar) + "\n\n" + report.findings_table(ar) + "\n\n"
        "![Matriz](img/matriz-de-riscos.png)\n")
    (REPORTS / "relatorio-tecnico.md").write_text(report.technical_md(ib, ab, ir, ar, val))
    (REPORTS / "relatorio-executivo.md").write_text(report.executive_md(ib, ab, ar, val))
    charts.risk_matrices(ab["summary"]["matrix"], ar["summary"]["matrix"], REPORTS / "img/matriz-de-riscos.png",
                         ab["summary"]["total_findings"], ar["summary"]["total_findings"])
    charts.score_by_asset(val["by_asset"], REPORTS / "img/score-por-ativo.png")
    print(f"[+] relatórios em reports/ — validação: {val['passed']} passa, {val['failed']} falha, "
          f"{val['exceptions']} exceção; risco {val['score_before']} → {val['score_after']} (−{val['reduction_pct']}%)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqcscan", description="PQC Readiness Assessment toolkit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("discover", cmd_discover), ("assess", cmd_assess), ("cbom", cmd_cbom), ("scan", cmd_scan)):
        p = sub.add_parser(name)
        p.add_argument("--scenario", choices=["baseline", "remediated"], default="baseline")
        p.add_argument("--assets", default="lab/assets.yml")
        p.add_argument("--crqc-horizon", type=float, default=None,
                       help="sobrescreve Z de Mosca (análise de sensibilidade)")
        p.set_defaults(fn=fn)
    p = sub.add_parser("report")
    p.set_defaults(fn=cmd_report)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()

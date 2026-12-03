#!/usr/bin/env python3
"""Gera docs/07-catalogo-deteccoes.md a partir das regras Sigma e Elastic.

Uso:  python3 tools/gen_catalog.py
"""
from __future__ import annotations
import json
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "detections" / "sigma"
ELASTIC_DIR = ROOT / "detections" / "elastic"
OUT = ROOT / "docs" / "07-catalogo-deteccoes.md"


def main() -> None:
    elastic_rows, sigma_rows = [], []

    for p in sorted(ELASTIC_DIR.glob("*.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        tech = r["threat"][0]["technique"][0]
        tactic = r["threat"][0]["tactic"]["name"]
        elastic_rows.append(
            f"| `{r['rule_id']}` | {r['name']} | {tech['id']} | {tactic} | "
            f"{r['type']} | {r['severity']} | {r['risk_score']} |"
        )

    for p in sorted(SIGMA_DIR.glob("*.yml")):
        r = yaml.safe_load(p.read_text(encoding="utf-8"))
        techs = ", ".join(t.replace("attack.", "").upper()
                          for t in r.get("tags", []) if t.startswith("attack.t"))
        sigma_rows.append(f"| `{p.name}` | {r['title']} | {techs} | {r['level']} |")

    md = [
        "# 07 — Catálogo de detecções",
        "",
        "> Gerado automaticamente por `tools/gen_catalog.py`. Não edite à mão.",
        "",
        f"**Total:** {len(elastic_rows)} regras Elastic · {len(sigma_rows)} regras Sigma.",
        "",
        "## Regras Elastic (Detection Engine)",
        "",
        "| rule_id | Nome | Técnica | Tática | Tipo | Severidade | Risk |",
        "|---|---|---|---|---|---|---|",
        *elastic_rows,
        "",
        "## Regras Sigma (portáveis)",
        "",
        "| Arquivo | Título | Técnica(s) | Nível |",
        "|---|---|---|---|",
        *sigma_rows,
        "",
    ]
    OUT.write_text("\n".join(md), encoding="utf-8")
    print(f"Catálogo gerado: {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

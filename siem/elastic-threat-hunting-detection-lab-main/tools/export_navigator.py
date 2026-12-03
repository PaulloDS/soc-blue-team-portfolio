#!/usr/bin/env python3
"""Gera um layer para o MITRE ATT&CK Navigator a partir das regras Elastic do lab.

Uso:  python3 tools/export_navigator.py
Saída: reports/attack-navigator-layer.json  (importe em mitre-attack.github.io/attack-navigator)
"""
from __future__ import annotations
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ELASTIC_DIR = ROOT / "detections" / "elastic"
OUT = ROOT / "reports" / "attack-navigator-layer.json"


def main() -> None:
    techniques = {}
    for p in ELASTIC_DIR.glob("*.json"):
        rule = json.loads(p.read_text(encoding="utf-8"))
        for threat in rule.get("threat", []):
            for tech in threat.get("technique", []):
                tid = tech["id"]
                techniques.setdefault(tid, []).append(rule["name"])

    layer = {
        "name": "ETH-Lab — cobertura de detecção",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Técnicas cobertas por regras do Elastic Threat Hunting & Detection Engineering Lab.",
        "sorting": 3,
        "techniques": [
            {
                "techniqueID": tid,
                "score": len(rules),
                "color": "#2e7d32",
                "comment": "; ".join(sorted(set(rules))),
                "enabled": True,
            }
            for tid, rules in sorted(techniques.items())
        ],
        "gradient": {
            "colors": ["#e8f5e9", "#2e7d32"],
            "minValue": 0,
            "maxValue": max((len(v) for v in techniques.values()), default=1),
        },
        "legendItems": [{"label": "coberto por regra(s)", "color": "#2e7d32"}],
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(layer, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Layer com {len(techniques)} técnica(s): {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

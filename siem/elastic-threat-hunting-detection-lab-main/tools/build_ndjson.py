#!/usr/bin/env python3
"""Empacota as regras JSON em detections/elastic/ num único arquivo NDJSON
importável no Kibana (Security > Rules > Import).

Uso:  python3 tools/build_ndjson.py
Saída: detections/elastic/eth-lab-rules.ndjson
"""
from __future__ import annotations
import json
import pathlib

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "detections" / "elastic"
OUT = RULES_DIR / "eth-lab-rules.ndjson"


def main() -> None:
    files = sorted(p for p in RULES_DIR.glob("*.json"))
    if not files:
        raise SystemExit("Nenhuma regra .json encontrada. Rode antes: python3 tools/gen_elastic_rules.py")
    lines = []
    for f in files:
        doc = json.loads(f.read_text(encoding="utf-8"))
        lines.append(json.dumps(doc, ensure_ascii=False))
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"NDJSON com {len(lines)} regra(s): {OUT.relative_to(RULES_DIR.parent.parent)}")


if __name__ == "__main__":
    main()

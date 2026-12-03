#!/usr/bin/env python3
"""Mede a cobertura de detecção comparando o ground truth das simulações
(reports/ground-truth.csv) com os alertas gerados pelo Detection Engine.

Para cada técnica emulada, responde: houve alerta? em quanto tempo (MTTD)?

Uso:
  export KIBANA_URL=http://localhost:5601 ELASTIC_USER=elastic ELASTIC_PASSWORD='...'
  python3 tools/measure_coverage.py --ground-truth reports/ground-truth.csv

Requer: requests (pip install requests). Lê os alertas do índice .alerts-security.alerts-*.
"""
from __future__ import annotations
import argparse
import csv
import datetime as dt
import os
import pathlib
import sys

try:
    import requests
except ImportError:
    sys.exit("Instale a dependência: pip install requests")

ROOT = pathlib.Path(__file__).resolve().parent.parent


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Mede cobertura de detecção (ground truth vs alertas).")
    p.add_argument("--ground-truth", default=str(ROOT / "reports" / "ground-truth.csv"))
    p.add_argument("--kibana-url", default=os.environ.get("KIBANA_URL", "http://localhost:5601"))
    p.add_argument("--window-min", type=int, default=30,
                   help="janela após a execução para procurar o alerta (min)")
    p.add_argument("--out", default=str(ROOT / "reports" / "coverage-report.md"))
    return p.parse_args()


def load_ground_truth(path: str) -> list[dict]:
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            if r.get("phase", "execute") == "execute":
                rows.append(r)
    return rows


def query_alerts(session: requests.Session, kibana: str, tech: str,
                 start: dt.datetime, end: dt.datetime) -> list[dict]:
    """Busca alertas cuja técnica MITRE bate com `tech` na janela [start, end]."""
    body = {
        "size": 50,
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {
                        "gte": start.isoformat(), "lte": end.isoformat()}}},
                    {"term": {"kibana.alert.rule.threat.technique.id": tech}},
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
    }
    url = f"{kibana}/api/detection_engine/signals/search"
    resp = session.post(url, json=body, headers={"kbn-xsrf": "true"}, timeout=30)
    resp.raise_for_status()
    return resp.json().get("hits", {}).get("hits", [])


def main() -> None:
    args = parse_args()
    gt = load_ground_truth(args.ground_truth)
    if not gt:
        sys.exit(f"Sem linhas 'execute' em {args.ground_truth}. Rode as simulações primeiro.")

    user = os.environ.get("ELASTIC_USER", "elastic")
    pwd = os.environ.get("ELASTIC_PASSWORD")
    if not pwd:
        sys.exit("Defina ELASTIC_PASSWORD no ambiente.")

    session = requests.Session()
    session.auth = (user, pwd)

    results, detected = [], 0
    for row in gt:
        tech = row["technique_id"]
        t0 = dt.datetime.fromisoformat(row["timestamp_utc"].replace("Z", "+00:00"))
        t1 = t0 + dt.timedelta(minutes=args.window_min)
        try:
            hits = query_alerts(session, args.kibana_url, tech, t0, t1)
        except requests.HTTPError as e:
            print(f"[!] erro consultando {tech}: {e}", file=sys.stderr)
            hits = []

        if hits:
            detected += 1
            first = dt.datetime.fromisoformat(
                hits[0]["_source"]["@timestamp"].replace("Z", "+00:00"))
            mttd = (first - t0).total_seconds()
            results.append((tech, True, f"{mttd:.0f}s", len(hits)))
        else:
            results.append((tech, False, "-", 0))

    total = len(results)
    pct = 100 * detected / total if total else 0

    lines = [
        "# Relatório de cobertura de detecção",
        "",
        f"- Gerado em: {dt.datetime.now(dt.timezone.utc).isoformat()}",
        f"- Técnicas emuladas: **{total}**",
        f"- Detectadas: **{detected}** ({pct:.0f}%)",
        "",
        "| Técnica | Detectada | MTTD | # alertas |",
        "|---|---|---|---|",
    ]
    for tech, ok, mttd, n in results:
        lines.append(f"| {tech} | {'✅' if ok else '❌'} | {mttd} | {n} |")

    report = "\n".join(lines) + "\n"
    pathlib.Path(args.out).write_text(report, encoding="utf-8")
    print(report)
    print(f"[+] Relatório salvo em {args.out}")


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
# Importa o NDJSON de regras no Detection Engine via API do Kibana.
# Uso:
#   export KIBANA_URL=http://localhost:5601
#   export ELASTIC_USER=elastic
#   export ELASTIC_PASSWORD='...'
#   ./tools/deploy_rules.sh
set -euo pipefail

KIBANA_URL="${KIBANA_URL:-http://localhost:5601}"
ELASTIC_USER="${ELASTIC_USER:-elastic}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDJSON="$ROOT/detections/elastic/eth-lab-rules.ndjson"

if [[ -z "${ELASTIC_PASSWORD:-}" ]]; then
  echo "Defina ELASTIC_PASSWORD no ambiente." >&2
  exit 1
fi

if [[ ! -f "$NDJSON" ]]; then
  echo "NDJSON não encontrado. Gere com: python3 tools/gen_elastic_rules.py && python3 tools/build_ndjson.py" >&2
  exit 1
fi

echo "[+] Importando regras em $KIBANA_URL ..."
curl -sS -u "$ELASTIC_USER:$ELASTIC_PASSWORD" \
  -X POST "$KIBANA_URL/api/detection_engine/rules/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  -F "file=@$NDJSON;type=application/ndjson" | python3 -m json.tool

echo "[+] Concluído. Habilite as regras em Security > Rules (ou via API _bulk_action)."

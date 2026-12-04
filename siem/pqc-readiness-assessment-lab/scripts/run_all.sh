#!/usr/bin/env bash
# =============================================================================
# run_all.sh — ciclo completo: PKI → baseline → discovery/assessment →
#              remediation → nova varredura → validação → relatórios
#
#   ./scripts/run_all.sh docker    # padrão (docker compose)
#   ./scripts/run_all.sh native    # sem Docker (lab/native/run_native.sh)
# =============================================================================
set -euo pipefail
MODE="${1:-docker}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

echo "=== [0] PKI do laboratório ==="
OPENSSL="${OPENSSL_BIN:-openssl}" lab/pki/gen_pki.sh

echo "=== [1] Subindo cenário BASELINE (${MODE}) ==="
if [[ "${MODE}" == "docker" ]]; then
  (cd lab && LAB_MODE=baseline docker compose up -d --build --force-recreate)
else
  sudo NGINX_BIN="${NGINX_BIN:-nginx}" OPENSSL="${OPENSSL_BIN:-openssl}" lab/native/run_native.sh baseline
fi
sleep 3

echo "=== [2] DISCOVERY + ASSESSMENT (baseline) ==="
scripts/run_discovery.sh baseline

echo "=== [3] REMEDIATION + VALIDAÇÃO ==="
scripts/apply_remediation.sh "${MODE}"

echo "=== Pronto: veja reports/relatorio-executivo.md e reports/relatorio-tecnico.md ==="

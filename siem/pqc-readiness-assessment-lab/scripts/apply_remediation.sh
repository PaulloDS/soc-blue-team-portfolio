#!/usr/bin/env bash
# =============================================================================
# apply_remediation.sh — Etapa 3 (Remediation): troca o lab para as configurações
# remediadas, faz nova varredura e gera os relatórios comparativos.
#
#   ./scripts/apply_remediation.sh docker   # usa docker compose
#   ./scripts/apply_remediation.sh native   # usa lab/native/run_native.sh
#
# Tudo o que muda está versionado em lab/services/*/remediated e lab/pki/gen_pki.sh —
# a "mudança" é auditável por diff (git diff --no-index baseline remediated).
# =============================================================================
set -euo pipefail
MODE="${1:-docker}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}/lab"

echo "[*] Diferenças de configuração aplicadas:"
diff -ru services/nginx/baseline services/nginx/remediated | grep -E '^[+-] *ssl_' || true
diff -u services/ssh/sshd_baseline.conf services/ssh/sshd_remediated.conf | grep -E '^[+-](Kex|HostKey|Ciphers|MACs)' || true

if [[ "${MODE}" == "docker" ]]; then
  LAB_MODE=remediated docker compose --profile pq up -d --force-recreate
else
  sudo NGINX_BIN="${NGINX_BIN:-nginx}" OPENSSL="${OPENSSL_BIN:-openssl}" ./native/run_native.sh remediated
fi
sleep 3
"${ROOT}/scripts/run_discovery.sh" remediated
cd "${ROOT}" && python3 -m pqcscan report

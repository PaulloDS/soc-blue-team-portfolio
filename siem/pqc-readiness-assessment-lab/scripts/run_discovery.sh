#!/usr/bin/env bash
# =============================================================================
# run_discovery.sh — Etapa 1 (Discovery) completa para um cenário do lab
#
#   ./scripts/run_discovery.sh baseline
#   ./scripts/run_discovery.sh remediated
#
# Coleta, em ordem:
#   1. Nmap        : serviços, ssl-enum-ciphers, ssl-cert, ssh2-enum-algos, ssh-hostkey
#   2. testssl.sh  : protocolos, forward secrecy, KEMs, certificado, vulnerabilidades
#   3. tshark      : captura PASSIVA de handshakes de um cliente PQ e de um cliente legado
#   4. pqcscan     : sondas próprias + ingestão de 1–3 → inventory.json, assessment.json, CBOM
#
# Variáveis: OPENSSL_BIN (cliente com ML-KEM, OpenSSL >= 3.5), LEGACY_OPENSSL (cliente
# sem PQ, ex.: OpenSSL 3.0 do sistema), TESTSSL (caminho do testssl.sh), IFACE (lo).
# Rode SOMENTE contra o laboratório (127.0.0.1). Requer privilégio para captura.
# =============================================================================
set -euo pipefail
SCEN="${1:-baseline}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RAW="${ROOT}/results/${SCEN}/raw"
TARGET="127.0.0.1"
TLS_PORTS=(8443 9443 10443 11443)
SSH_PORT=2222
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
LEGACY_OPENSSL="${LEGACY_OPENSSL:-}"
TESTSSL="${TESTSSL:-testssl.sh}"
IFACE="${IFACE:-lo}"
# Raízes da PKI do lab: sem elas o testssl.sh acusa "chain of trust" (AC privada)
CA_DIR="${ROOT}/lab/pki/out"
TESTSSL_ADD_CA="${TESTSSL_ADD_CA:-$(ls "${CA_DIR}"/*/root-ca*.crt 2>/dev/null | paste -sd, -)}"
export OPENSSL_BIN

mkdir -p "${RAW}"
rm -f "${RAW}"/*
open_ports=()
for p in "${TLS_PORTS[@]}"; do
  (exec 3<>"/dev/tcp/${TARGET}/${p}") 2>/dev/null && open_ports+=("${p}")
done
plist="$(IFS=,; echo "${open_ports[*]}"),${SSH_PORT}"
echo "[*] cenário=${SCEN} · portas TLS abertas: ${open_ports[*]} · SSH: ${SSH_PORT}"

# 1) Nmap ----------------------------------------------------------------------
echo "[1/4] nmap"
nmap -Pn -sV -p "${plist}" \
  --script ssl-enum-ciphers,ssl-cert,ssh2-enum-algos,ssh-hostkey \
  -oX "${RAW}/nmap.xml" -oN "${RAW}/nmap.txt" "${TARGET}" >/dev/null

# 2) testssl.sh ----------------------------------------------------------------
echo "[2/4] testssl.sh"
for p in "${open_ports[@]}"; do
  OPENSSL="${TESTSSL_OPENSSL:-$(command -v "${OPENSSL_BIN}")}" "${TESTSSL}" --quiet --color 0 --warnings off \
    ${TESTSSL_ADD_CA:+--add-ca "${TESTSSL_ADD_CA}"} -p -f -S -U --jsonfile "${RAW}/testssl-${p}.json" "${TARGET}:${p}" > "${RAW}/testssl-${p}.txt" 2>&1 || true
done

# 3) Captura passiva dos handshakes --------------------------------------------
echo "[3/4] tshark (captura em ${IFACE})"
filter="$(printf 'tcp port %s or ' "${open_ports[@]}")"; filter="${filter% or }"
tshark -q -i "${IFACE}" -f "${filter}" -w "${RAW}/handshakes.pcapng" >/dev/null 2>&1 &
TSPID=$!
sleep 3
for p in "${open_ports[@]}"; do
  # cliente "moderno" com ML-KEM
  timeout 5 "${OPENSSL_BIN}" s_client -connect "${TARGET}:${p}" </dev/null >/dev/null 2>&1 || true
  # cliente legado sem PQ (se disponível)
  if [[ -n "${LEGACY_OPENSSL}" ]]; then
    timeout 5 "${LEGACY_OPENSSL}" s_client -connect "${TARGET}:${p}" -cipher 'DEFAULT:@SECLEVEL=0' </dev/null >/dev/null 2>&1 || true
  fi
done
sleep 2
kill "${TSPID}" 2>/dev/null || true
wait "${TSPID}" 2>/dev/null || true

# 4) pqcscan -------------------------------------------------------------------
echo "[4/4] pqcscan"
cd "${ROOT}"
python3 -m pqcscan scan --scenario "${SCEN}"
echo "[+] evidências brutas em results/${SCEN}/raw/"

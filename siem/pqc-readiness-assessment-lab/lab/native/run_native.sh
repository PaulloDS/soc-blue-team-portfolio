#!/usr/bin/env bash
# =============================================================================
# run_native.sh — sobe o MESMO lab do docker-compose, sem Docker
# (útil em VM Linux sem Docker ou em ambientes onde o daemon não está disponível).
#
#   sudo ./run_native.sh baseline     # estado "como encontrado"
#   sudo ./run_native.sh remediated   # estado pós-remediação (+ pq-internal)
#   sudo ./run_native.sh stop
#
# Requisitos: nginx compilado com OpenSSL >= 3.5 (para grupos ML-KEM), OpenSSL 3.5
# (binário em $OPENSSL), OpenSSH server. Variáveis: NGINX_BIN, OPENSSL, SSHD_BIN.
# =============================================================================
set -euo pipefail
MODE="${1:-baseline}"
HERE="$(cd "$(dirname "$0")" && pwd)"
LAB="$(cd "${HERE}/.." && pwd)"
RUN="/tmp/pqc-lab"
NGINX_BIN="${NGINX_BIN:-$(command -v nginx)}"
OPENSSL="${OPENSSL:-openssl}"
SSHD_BIN="${SSHD_BIN:-/usr/sbin/sshd}"
SSH_KEYGEN="${SSH_KEYGEN:-ssh-keygen}"

stop_all() {
  [[ -f "${RUN}/nginx.pid" ]] && kill "$(cat "${RUN}/nginx.pid")" 2>/dev/null || true
  [[ -f /tmp/sshd-lab.pid ]] && kill "$(cat /tmp/sshd-lab.pid)" 2>/dev/null || true
  [[ -f "${RUN}/pq-internal.pid" ]] && kill "$(cat "${RUN}/pq-internal.pid")" 2>/dev/null || true
  sleep 1
}

if [[ "${MODE}" == "stop" ]]; then stop_all; echo "[+] lab parado"; exit 0; fi
[[ "${MODE}" =~ ^(baseline|remediated)$ ]] || { echo "uso: $0 baseline|remediated|stop"; exit 1; }
[[ -d "${LAB}/pki/out" ]] || { echo "[!] rode antes: OPENSSL=${OPENSSL} ${LAB}/pki/gen_pki.sh"; exit 1; }

stop_all
mkdir -p "${RUN}/logs" "${RUN}/ssh" /run/sshd

# ---------------- nginx (3 serviços TLS) ----------------
{
  echo "worker_processes 1; pid ${RUN}/nginx.pid; error_log ${RUN}/logs/error.log;"
  echo "events { worker_connections 256; }"
  echo "http { access_log ${RUN}/logs/access.log;"
  for svc in legacy-portal corp-web api-gateway; do
    sed "s#/etc/nginx/pki#${LAB}/pki/out#g" "${LAB}/services/nginx/${MODE}/${svc}.conf"
  done
  echo "}"
} > "${RUN}/nginx.conf"
"${NGINX_BIN}" -t -c "${RUN}/nginx.conf" -p "${RUN}" 2>&1 | tail -1
"${NGINX_BIN}" -c "${RUN}/nginx.conf" -p "${RUN}"

# ---------------- sshd (vpn-ssh) ----------------
K="${RUN}/ssh"
[[ -f ${K}/ssh_host_rsa_key ]]      || ${SSH_KEYGEN} -q -t rsa -b 2048 -N '' -f ${K}/ssh_host_rsa_key
[[ -f ${K}/ssh_host_ecdsa_key ]]    || ${SSH_KEYGEN} -q -t ecdsa -b 256 -N '' -f ${K}/ssh_host_ecdsa_key
[[ -f ${K}/ssh_host_ecdsa384_key ]] || ${SSH_KEYGEN} -q -t ecdsa -b 384 -N '' -f ${K}/ssh_host_ecdsa384_key
[[ -f ${K}/ssh_host_ed25519_key ]]  || ${SSH_KEYGEN} -q -t ed25519 -N '' -f ${K}/ssh_host_ed25519_key
PQ="sntrup761x25519-sha512@openssh.com"
"${SSHD_BIN%sshd}ssh" -Q kex 2>/dev/null | grep -q '^mlkem768x25519-sha256$' && PQ="mlkem768x25519-sha256,${PQ}"
sed -e "s#/etc/ssh/lab#${K}#g" -e "s#@PQ_KEX@#${PQ}#" "${LAB}/services/ssh/sshd_${MODE}.conf" > "${K}/sshd_config"
"${SSHD_BIN}" -t -f "${K}/sshd_config"
"${SSHD_BIN}" -f "${K}/sshd_config" -E "${RUN}/logs/sshd.log"

# ---------------- pq-internal (só remediated) ----------------
if [[ "${MODE}" == "remediated" && -f "${LAB}/pki/out/remediated/pq-internal.crt" ]]; then
  OPENSSL="${OPENSSL}" PKI="${LAB}/pki/out" PORT=11443 \
    nohup "${LAB}/services/pq-internal/run.sh" >"${RUN}/logs/pq-internal.log" 2>&1 &
  echo $! > "${RUN}/pq-internal.pid"
fi

sleep 1
echo "[+] lab '${MODE}' no ar:"
ss -ltnp 2>/dev/null | grep -E ':(8443|9443|10443|11443|2222) ' | awk '{print "    " $4}'

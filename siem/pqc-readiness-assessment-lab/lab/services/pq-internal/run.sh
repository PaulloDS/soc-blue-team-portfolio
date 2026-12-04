#!/bin/sh
# pq-internal — PoC de canal INTERNO "totalmente pós-quântico":
#   autenticação  : certificado ML-DSA-65 (FIPS 204) emitido por raiz ML-DSA-65
#   troca de chave: X25519MLKEM768 (híbrido ML-KEM-768 + X25519, FIPS 203)
# Uso restrito a clientes controlados (navegadores ainda não aceitam certificados ML-DSA).
OPENSSL="${OPENSSL:-openssl}"
PKI="${PKI:-/etc/nginx/pki}"
exec ${OPENSSL} s_server -quiet -accept "${PORT:-11443}" -www -tls1_3 \
  -cert "${PKI}/remediated/pq-internal.crt" -key "${PKI}/remediated/pq-internal.key" \
  -cert_chain "${PKI}/remediated/root-ca-pq.crt" \
  -groups X25519MLKEM768:SecP384r1MLKEM1024

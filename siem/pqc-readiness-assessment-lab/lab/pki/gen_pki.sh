#!/usr/bin/env bash
# =============================================================================
# gen_pki.sh — PKI do laboratório "NovaFin" (empresa FICTÍCIA)
#
# Gera dois cenários de certificados:
#   baseline/   → estado "como encontrado": raiz RSA-2048 de 20 anos, leaf RSA-1024
#                 autoassinado com SHA-1, leaf RSA-2048 e leaf ECDSA P-256.
#   remediated/ → estado "pós-remediação": raiz ECDSA P-384 (perfil interino
#                 CNSA 1.0), leafs P-384 e, se o OpenSSL suportar (>= 3.5),
#                 uma raiz + leaf ML-DSA-65 (FIPS 204) como PoC de PKI pós-quântica.
#
# Uso:  OPENSSL=/opt/openssl35/bin/openssl ./gen_pki.sh
# Todo o material é de LABORATÓRIO. Nunca reutilize estas chaves.
# =============================================================================
set -euo pipefail

OPENSSL="${OPENSSL:-openssl}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${HERE}/out"
APPKEYS="${HERE}/../apps/payments-api/keys"
DOMAIN="novafin.lab"

rm -rf "${OUT}"
mkdir -p "${OUT}/baseline" "${OUT}/remediated" "${APPKEYS}"

echo "[*] OpenSSL em uso: $(${OPENSSL} version)"

ext_leaf() {  # $1 = CN  → arquivo de extensões para um certificado de servidor
  cat > "$2" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$1,DNS:localhost,IP:127.0.0.1
EOF
}

ext_ca() {
  cat > "$1" <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
}

# ----------------------------------------------------------------------------
# BASELINE
# ----------------------------------------------------------------------------
B="${OUT}/baseline"
ext_ca "${B}/ca.ext"

echo "[*] baseline: raiz RSA-2048 com validade de 20 anos"
${OPENSSL} genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${B}/root-ca.key" 2>/dev/null
${OPENSSL} req -x509 -new -key "${B}/root-ca.key" -sha256 -days 7300 \
  -subj "/C=BR/O=NovaFin (ficticia)/CN=NovaFin Root CA 2016" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "${B}/root-ca.crt"

echo "[*] baseline: legacy-portal — RSA-1024 autoassinado com SHA-1"
${OPENSSL} genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "${B}/legacy-portal.key" 2>/dev/null
${OPENSSL} req -x509 -new -key "${B}/legacy-portal.key" -sha1 -days 3650 \
  -subj "/C=BR/O=NovaFin (ficticia)/CN=legacy-portal.${DOMAIN}" \
  -addext "subjectAltName=DNS:legacy-portal.${DOMAIN},DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -out "${B}/legacy-portal.crt" 2>/dev/null

issue() {  # $1=dir $2=nome $3=algoritmo(genpkey args) $4=digest $5=dias $6=ca-prefix
  local d="$1" n="$2" alg="$3" dg="$4" days="$5" ca="$6"
  # shellcheck disable=SC2086
  ${OPENSSL} genpkey ${alg} -out "${d}/${n}.key" 2>/dev/null
  ${OPENSSL} req -new -key "${d}/${n}.key" -subj "/C=BR/O=NovaFin (ficticia)/CN=${n}.${DOMAIN}" -out "${d}/${n}.csr"
  ext_leaf "${n}.${DOMAIN}" "${d}/${n}.ext"
  local dflag=""; [[ -n "${dg}" ]] && dflag="-${dg}"
  # shellcheck disable=SC2086
  ${OPENSSL} x509 -req -in "${d}/${n}.csr" -CA "${d}/${ca}.crt" -CAkey "${d}/${ca}.key" \
    -CAcreateserial ${dflag} -days "${days}" -extfile "${d}/${n}.ext" -out "${d}/${n}.crt" 2>/dev/null
  cat "${d}/${n}.crt" "${d}/${ca}.crt" > "${d}/${n}.chain.crt"
}

echo "[*] baseline: corp-web — RSA-2048 emitido pela raiz"
issue "${B}" corp-web "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" sha256 825 root-ca
echo "[*] baseline: api-gateway — ECDSA P-256 emitido pela raiz"
issue "${B}" api-gateway "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" sha256 825 root-ca

# ----------------------------------------------------------------------------
# REMEDIATED
# ----------------------------------------------------------------------------
R="${OUT}/remediated"
echo "[*] remediated: raiz de TRANSIÇÃO ECDSA P-384 / SHA-384 (perfil interino CNSA 1.0), validade 4 anos"
${OPENSSL} genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "${R}/root-ca-g2.key" 2>/dev/null
${OPENSSL} req -x509 -new -key "${R}/root-ca-g2.key" -sha384 -days 1461 \
  -subj "/C=BR/O=NovaFin (ficticia)/CN=NovaFin Root CA G2 (P-384)" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "${R}/root-ca-g2.crt"

for n in legacy-portal corp-web api-gateway; do
  echo "[*] remediated: ${n} — ECDSA P-384 / SHA-384, validade 200 dias"
  issue "${R}" "${n}" "-algorithm EC -pkeyopt ec_paramgen_curve:P-384" sha384 200 root-ca-g2
done

if ${OPENSSL} list -signature-algorithms 2>/dev/null | grep -qi "ML-DSA-65"; then
  echo "[*] remediated: PoC PKI pós-quântica — raiz e leaf ML-DSA-65 (FIPS 204)"
  ${OPENSSL} genpkey -algorithm ML-DSA-65 -out "${R}/root-ca-pq.key"
  ${OPENSSL} req -x509 -new -key "${R}/root-ca-pq.key" -days 3650 \
    -subj "/C=BR/O=NovaFin (ficticia)/CN=NovaFin PQ Root CA (ML-DSA-65) - PoC" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "${R}/root-ca-pq.crt"
  issue "${R}" pq-internal "-algorithm ML-DSA-65" "" 200 root-ca-pq
else
  echo "[!] OpenSSL sem ML-DSA (precisa >= 3.5): PoC pq-internal não será gerada"
fi

# ----------------------------------------------------------------------------
# Material criptográfico "esquecido" na aplicação (alvo do code/key scan)
# ----------------------------------------------------------------------------
echo "[*] app payments-api: chaves de parceiro e de assinatura JWT"
${OPENSSL} genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${APPKEYS}/jwt_signing_rs256.pem" 2>/dev/null
${OPENSSL} genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${APPKEYS}/.tmp_partner.pem" 2>/dev/null
${OPENSSL} pkey -in "${APPKEYS}/.tmp_partner.pem" -pubout -out "${APPKEYS}/partner_bank_rsa_pub.pem"
rm -f "${APPKEYS}/.tmp_partner.pem"
${OPENSSL} genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${APPKEYS}/ecdh_static_p256.pem" 2>/dev/null
cp "${B}/root-ca.crt" "${APPKEYS}/trusted_root_2016.crt"

rm -f "${OUT}"/*/*.csr "${OUT}"/*/*.ext "${OUT}"/*/*.srl
echo "[+] PKI gerada em ${OUT}"

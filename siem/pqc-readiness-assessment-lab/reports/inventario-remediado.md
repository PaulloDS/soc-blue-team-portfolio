# Inventário criptográfico — cenário `remediated`
> Coleta: 2026-12-04T16:29:33+00:00 · cliente: `OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)` · cliente com ML-KEM: ✅ · organização: NovaFin (fictícia)

## 1. Serviços TLS

| Ativo | Endpoint | Protocolos aceitos | Cipher padrão | Troca de chaves padrão | RSA estático aceito | Grupos PQ aceitos |
|---|---|---|---|---|---|---|
| legacy-portal | 127.0.0.1:8443 | TLSv1.2 | ECDHE-ECDSA-AES256-GCM-SHA384 | secp384r1 (⚠️ Shor) | ❌ | nenhum |
| corp-web | 127.0.0.1:9443 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 (✅ Híbrido PQ) | ❌ | X25519MLKEM768, SecP384r1MLKEM1024 |
| api-gateway | 127.0.0.1:10443 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 (✅ Híbrido PQ) | ❌ | X25519MLKEM768, SecP384r1MLKEM1024 |
| pq-internal | 127.0.0.1:11443 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 (✅ Híbrido PQ) | ❌ | X25519MLKEM768, SecP384r1MLKEM1024 |

### Grupos TLS 1.3 sondados (`-groups`)

| Ativo | X25519 | secp256r1 | secp384r1 | X25519MLKEM768 | SecP256r1MLKEM768 | SecP384r1MLKEM1024 |
|---|---|---|---|---|---|---|
| legacy-portal | ❌ | ❌ | ✅ | n/v | n/v | n/v |
| corp-web | ✅ | ❌ | ❌ | ✅ | ❌ | ✅ |
| api-gateway | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ |
| pq-internal | ❌ | ❌ | ❌ | ✅ | ❌ | ✅ |

## 2. Certificados

| Origem | CN | Tipo | Chave | Assinatura | Validade | Quântico | ≥ CNSA 1.0 |
|---|---|---|---|---|---|---|---|
| legacy-portal | legacy-portal.novafin.lab | leaf | ECDSA P-384 | ecdsa-with-SHA384 | 2027-06-22 | ⚠️ Shor | ✅ |
| legacy-portal | NovaFin Root CA G2 (P-384) | AC | ECDSA P-384 | ecdsa-with-SHA384 | 2030-12-04 | ⚠️ Shor | ✅ |
| corp-web | corp-web.novafin.lab | leaf | ECDSA P-384 | ecdsa-with-SHA384 | 2027-06-22 | ⚠️ Shor | ✅ |
| api-gateway | api-gateway.novafin.lab | leaf | ECDSA P-384 | ecdsa-with-SHA384 | 2027-06-22 | ⚠️ Shor | ✅ |
| pq-internal | pq-internal.novafin.lab | leaf | ML-DSA-65 | ML-DSA-65 | 2027-06-22 | ✅ PQ | — |
| pq-internal | NovaFin PQ Root CA (ML-DSA-65) - PoC | AC | ML-DSA-65 | ML-DSA-65 | 2036-12-01 | ✅ PQ | — |
| payments-api-code | NovaFin Root CA 2016 | AC | RSA-2048 | sha256WithRSAEncryption | 2046-11-29 | ⚠️ Shor | — |

## 3. SSH — vpn-ssh (`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`)

| Ordem | KEX | Família | Quântico | Clássico |
|---|---|---|---|---|
| 1 | sntrup761x25519-sha512@openssh.com | HYBRID | ✅ Híbrido PQ | ok |
| 2 | curve25519-sha256 | ECC | ⚠️ Shor | ok |

Host keys: ECDSA-384, ED25519-256 · Cifras: aes256-gcm@openssh.com, chacha20-poly1305@openssh.com · MACs: hmac-sha2-512-etm@openssh.com, hmac-sha2-256-etm@openssh.com

## 4. Dependências criptográficas em código — payments-api-code

| Arquivo:linha | Regra | Primitivo | Uso | Quântico | Clássico |
|---|---|---|---|---|---|
| `config/settings.yaml:3` | CFG-JWT-ALG | JWT alg em config | signature | ⚠️ Shor | ok |
| `config/settings.yaml:10` | CFG-RSA-KEK | RSA key-wrapping em config | encryption | ⚠️ Shor | ok |
| `config/settings.yaml:6` | CFG-TLS-OLD | TLS mínimo legado | protocol | — | broken |
| `config/settings.yaml:9` | CFG-AES128 | AES-128 em config | symmetric | ◐ Grover | ok |
| `src/legacy_utils.py:6` | PY-MD5 | MD5 | hash | — | broken |
| `src/legacy_utils.py:10` | PY-SHA1 | SHA-1 | hash | — | broken |
| `src/partner_link.py:12` | PY-ECDH | ECDH key agreement | key-establishment | ⚠️ Shor | ok |
| `src/partner_link.py:17` | PY-EC-GEN | EC keygen | key-establishment | ⚠️ Shor | ok |
| `src/tokens.py:13` | PY-JWT-RS | JWT RSA/ECDSA signature | signature | ⚠️ Shor | ok |
| `src/vault.py:13` | PY-RSA-GEN | RSA keygen | encryption | ⚠️ Shor | ok |
| `src/vault.py:21` | PY-RSA-OAEP | RSA-OAEP (key wrapping) | encryption | ⚠️ Shor | ok |
| `src/vault.py:17` | PY-AES128 | AES-128 | symmetric | ◐ Grover | ok |
| `src/webhook-signer.js:4` | JS-RSA-GEN | RSA keygen | signature | ⚠️ Shor | ok |
| `src/webhook-signer.js:7` | JS-SIGN-SHA1 | RSA-SHA1 signature | signature | ⚠️ Shor | broken |

**Material de chave encontrado:**

| Arquivo | Tipo | Algoritmo | Quântico |
|---|---|---|---|
| `payments-api/keys/ecdh_static_p256.pem` | privada | ECDSA P-256 | ⚠️ Shor |
| `payments-api/keys/jwt_signing_rs256.pem` | privada | RSA-2048 | ⚠️ Shor |
| `payments-api/keys/partner_bank_rsa_pub.pem` | pública | RSA-2048 | ⚠️ Shor |

## 5. Evidências das ferramentas externas

**Nmap** `nmap -Pn -sV -p 8443,9443,10443,11443,2222 --script ssl-enum-ciphers,ssl-cert,ssh2-enum-algos,ssh-hostkey -oX results/remediated/raw/nmap.xml -oN results/remediated/raw/nmap.txt 127.0.0.1`

| Porta | Serviço | Protocolos (Nmap) | Suites | Nota mínima |
|---|---|---|---|---|
| 2222 | OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 | SSH | 4 KEX | — |
| 8443 | nginx 1.28.0 | TLSv1.2 | 1 | A |
| 9443 | nginx 1.28.0 | — | — | ssl-enum-ciphers sem resultado |
| 10443 | cirrossp | — | — | ssl-enum-ciphers sem resultado |
| 11443 | unknown | — | — | ssl-enum-ciphers sem resultado |

**testssl.sh** — contagem por severidade

| Alvo | CRITICAL | HIGH | MEDIUM | LOW | Principais IDs |
|---|---|---|---|---|---|
| 10443 | 0 | 0 | 0 | 0 | — |
| 11443 | 0 | 0 | 0 | 0 | — |
| 8443 | 0 | 1 | 1 | 0 | cert_revocation; FS_KEMs |
| 9443 | 0 | 0 | 0 | 0 | — |

**Wireshark/tshark** — inventário passivo dos handshakes capturados

Dois clientes por porta: um com ML-KEM (OpenSSL 3.5) e um legado (OpenSSL 3.0).

| Porta | ClientHello oferecido (tamanho · grupos) | Negociado (ServerHello) |
|---|---|---|
| 8443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.2 / sem key_share (TLS 1.2) |
| 9443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.3 / X25519MLKEM768<br>TLSv1.3 / x25519 |
| 10443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.3 / X25519MLKEM768 |
| 11443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.3 / X25519MLKEM768 |

# Inventário criptográfico — cenário `baseline`
> Coleta: 2026-12-04T16:28:08+00:00 · cliente: `OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)` · cliente com ML-KEM: ✅ · organização: NovaFin (fictícia)

## 1. Serviços TLS

| Ativo | Endpoint | Protocolos aceitos | Cipher padrão | Troca de chaves padrão | RSA estático aceito | Grupos PQ aceitos |
|---|---|---|---|---|---|---|
| legacy-portal | 127.0.0.1:8443 | TLSv1, TLSv1.1, TLSv1.2 | AES128-SHA | RSA-key-transport (⚠️ Shor) | ✅ | nenhum |
| corp-web | 127.0.0.1:9443 | TLSv1.2 | ECDHE-RSA-AES128-GCM-SHA256 | prime256v1 (⚠️ Shor) | ✅ | nenhum |
| api-gateway | 127.0.0.1:10443 | TLSv1.2, TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519 (⚠️ Shor) | ❌ | nenhum |

### Grupos TLS 1.3 sondados (`-groups`)

| Ativo | X25519 | secp256r1 | secp384r1 | X25519MLKEM768 | SecP256r1MLKEM768 | SecP384r1MLKEM1024 |
|---|---|---|---|---|---|---|
| legacy-portal | ❌ | ❌ | ❌ | n/v | n/v | n/v |
| corp-web | ❌ | ✅ | ❌ | n/v | n/v | n/v |
| api-gateway | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ |

## 2. Certificados

| Origem | CN | Tipo | Chave | Assinatura | Validade | Quântico | ≥ CNSA 1.0 |
|---|---|---|---|---|---|---|---|
| legacy-portal | legacy-portal.novafin.lab | leaf | RSA-1024 | sha1WithRSAEncryption | 2036-12-01 | ⚠️ Shor | — |
| corp-web | corp-web.novafin.lab | leaf | RSA-2048 | sha256WithRSAEncryption | 2029-03-08 | ⚠️ Shor | — |
| corp-web | NovaFin Root CA 2016 | AC | RSA-2048 | sha256WithRSAEncryption | 2046-11-29 | ⚠️ Shor | — |
| api-gateway | api-gateway.novafin.lab | leaf | ECDSA P-256 | sha256WithRSAEncryption | 2029-03-08 | ⚠️ Shor | — |

## 3. SSH — vpn-ssh (`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`)

| Ordem | KEX | Família | Quântico | Clássico |
|---|---|---|---|---|
| 1 | diffie-hellman-group14-sha1 | DH | ⚠️ Shor | weak |
| 2 | diffie-hellman-group-exchange-sha1 | DH | ⚠️ Shor | weak |
| 3 | ecdh-sha2-nistp256 | ECC | ⚠️ Shor | ok |
| 4 | diffie-hellman-group14-sha256 | DH | ⚠️ Shor | ok |

Host keys: RSA-2048, ECDSA-256 · Cifras: aes128-cbc, aes256-cbc, aes128-ctr, aes256-ctr · MACs: hmac-sha1, hmac-sha2-256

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

**Nmap** `nmap -Pn -sV -p 8443,9443,10443,2222 --script ssl-enum-ciphers,ssl-cert,ssh2-enum-algos,ssh-hostkey -oX results/baseline/raw/nmap.xml -oN results/baseline/raw/nmap.txt 127.0.0.1`

| Porta | Serviço | Protocolos (Nmap) | Suites | Nota mínima |
|---|---|---|---|---|
| 2222 | OpenSSH 9.6p1 Ubuntu 3ubuntu13.20 | SSH | 6 KEX | — |
| 8443 | nginx 1.28.0 | TLSv1.0, TLSv1.1, TLSv1.2 | 9 | F |
| 9443 | nginx 1.28.0 | TLSv1.2 | 4 | A |
| 10443 | nginx 1.28.0 | TLSv1.2, TLSv1.3 | 6 | A |

**testssl.sh** — contagem por severidade

| Alvo | CRITICAL | HIGH | MEDIUM | LOW | Principais IDs |
|---|---|---|---|---|---|
| 10443 | 0 | 1 | 2 | 0 | cert_revocation; FS_KEMs; cert_extlifeSpan |
| 8443 | 1 | 2 | 4 | 5 | cert_chain_of_trust; cert_extlifeSpan; cert_revocation; FS_KEMs; cert_signatureAlgorithm |
| 9443 | 0 | 1 | 2 | 0 | cert_revocation; FS_KEMs; cert_extlifeSpan |

**Wireshark/tshark** — inventário passivo dos handshakes capturados

Dois clientes por porta: um com ML-KEM (OpenSSL 3.5) e um legado (OpenSSL 3.0).

| Porta | ClientHello oferecido (tamanho · grupos) | Negociado (ServerHello) |
|---|---|---|
| 8443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.2 / sem key_share (TLS 1.2) |
| 9443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.2 / sem key_share (TLS 1.2) |
| 10443 | 1515 B · key_share: X25519MLKEM768, x25519<br>294 B · key_share: x25519 | TLSv1.3 / x25519 |

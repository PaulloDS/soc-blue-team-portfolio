# Relatório Técnico — Avaliação de Prontidão para Criptografia Pós-Quântica

**Organização avaliada:** NovaFin (fictícia) — ambiente de laboratório isolado  
**Coleta baseline:** 2026-12-04T16:28:08+00:00 · **Coleta pós-remediação:** 2026-12-04T16:29:33+00:00  
**Cliente de auditoria:** `OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)` (ML-KEM: ✅)  
**Premissa de horizonte de CRQC (Z):** 10 anos — premissa de cenário, não previsão

> **Escopo e limite da conclusão.** Este relatório avalia **prontidão para a transição** pós-quântica. Identificar RSA, ECDSA ou ECDHE **não** significa que um sistema esteja comprometido ou seja explorável hoje. Riscos clássicos atuais e exposições quânticas futuras são reportados em categorias separadas.

## 1. Metodologia

Três etapas: **Discovery** (sondas ativas `openssl s_client` 3.5, leitura do `SSH_MSG_KEXINIT`, Nmap NSE, testssl.sh, captura passiva com tshark, varredura de código e de arquivos PEM) → **Assessment** (classificação por categoria e pontuação P×I, com P de confidencialidade derivada da desigualdade de Mosca) → **Remediation** (novas configurações, nova PKI, nova varredura e validação objetiva). Detalhes em `docs/03-metodologia-de-risco.md`.

| Categoria | Significado |
|---|---|
| `CLASSICO` | Risco clássico atual |
| `HNDL` | Exposição quântica — confidencialidade (HNDL) |
| `AUTH` | Exposição quântica — autenticação |
| `AGIL` | Agilidade / dívida de migração |
| `OK` | Mitigado (controle PQ presente) |

## 2. Resultado do Discovery (baseline)

O inventário completo está em [`inventario-baseline.md`](inventario-baseline.md) e o CBOM (CycloneDX 1.6) em [`cbom-baseline.json`](cbom-baseline.json). Resumo por ativo:

| Ativo | Tipo | Criticidade | Achados | Score total | Prontidão PQ |
|---|---|---|---|---|---|
| `legacy-portal` | tls | 3 | 9 | 94 | Vulnerável hoje |
| `corp-web` | tls | 5 | 5 | 81 | Clássico robusto (sem PQ) |
| `api-gateway` | tls | 5 | 3 | 41 | Clássico robusto (sem PQ) |
| `vpn-ssh` | ssh | 4 | 4 | 27 | Vulnerável hoje |
| `payments-api-code` | code | 5 | 8 | 99 | n/a |
| `internal-pki` | files | 5 | 2 | 28 | n/a |

## 3. Assessment (baseline)

**31 achados** · score total **370** · por nível: 🔴 Crítico: 5, 🟠 Alto: 10, 🟡 Médio: 12, 🔵 Baixo: 4 · por categoria: `HNDL` 7, `AUTH` 6, `AGIL` 8, `CLASSICO` 10

### 3.1 Matriz de riscos

| Prob. \ Impacto | I1 | I2 | I3 | I4 | I5 |
|---|---|---|---|---|---|
| **P5** | · | · | 🟠 2 | · | 🔴 4 |
| **P4** | · | · | 🟠 3 | · | 🔴 1 |
| **P3** | · | · | 🟡 4 | 🟠 1 | 🟠 4 |
| **P2** | · | 🔵 1 | 🟡 1 | 🟡 7 | · |
| **P1** | · | · | 🔵 2 | 🔵 1 | · |

![Matriz de riscos](img/matriz-de-riscos.png)

### 3.2 Achados (detalhe)

#### F-001 · 🔴 Crítico (25) — Troca de chaves 100% clássica (sem ML-KEM híbrido)
- **Ativo:** `api-gateway` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×5 · **Regra:** `T04`
- **Evidência:** Grupo negociado: X25519 (nenhum grupo híbrido aceito). Mosca: X=10 + Y=2 = 12 anos vs Z=10 (premissa). Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.3/x25519. testssl.sh FS_KEMs: "No KEMs offered, no PQ safe key exchange".
- **Recomendação:** Habilitar X25519MLKEM768 / SecP384r1MLKEM1024 (OpenSSL ≥ 3.5) em TLS 1.3.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Curto prazo (3–12 meses)

#### F-002 · 🔴 Crítico (25) — Transporte de chave RSA aceito (sem forward secrecy)
- **Ativo:** `corp-web` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×5 · **Regra:** `T03`
- **Evidência:** Handshake com cipher kRSA bem-sucedido: a chave de sessão viaja cifrada com a chave RSA do certificado — quem gravar o tráfego e um dia obtiver/quebrar essa chave decifra TODAS as sessões. Mosca: X=10 + Y=2 = 12 anos vs Z=10 (premissa).
- **Recomendação:** Remover suites de troca de chave RSA estática; exigir (EC)DHE já e grupo híbrido PQ em seguida.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-003 · 🔴 Crítico (25) — Troca de chaves 100% clássica (sem ML-KEM híbrido)
- **Ativo:** `corp-web` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×5 · **Regra:** `T04`
- **Evidência:** Grupo negociado: prime256v1 (TLS 1.3 indisponível — grupos híbridos impossíveis). Mosca: X=10 + Y=2 = 12 anos vs Z=10 (premissa). Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.2/TLS1.2 ECDHE/RSA. testssl.sh FS_KEMs: "No KEMs offered, no PQ safe key exchange".
- **Recomendação:** Habilitar X25519MLKEM768 / SecP384r1MLKEM1024 (OpenSSL ≥ 3.5) em TLS 1.3.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Curto prazo (3–12 meses)

#### F-004 · 🔴 Crítico (25) — Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção
- **Ativo:** `payments-api-code` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×5 · **Regra:** `K01`
- **Evidência:** config/settings.yaml:10 (RSA key-wrapping em config); src/partner_link.py:12 (ECDH key agreement); src/partner_link.py:17 (EC keygen); src/vault.py:13 (RSA keygen); src/vault.py:21 (RSA-OAEP (key wrapping)). Mosca: X=10 + Y=3 = 13 anos vs Z=10 (premissa).
- **Recomendação:** Prioridade de migração: trocar key-wrapping RSA-OAEP/ECDH por ML-KEM-768/1024 (FIPS 203), idealmente híbrido, e re-embrulhar as DEKs armazenadas.
- **Ação NSA:** 5 — Atualizar produtos para habilitar PQC (cobrar fornecedores) · **Horizonte:** Curto prazo (3–12 meses)

#### F-005 · 🔴 Crítico (20) — Raiz/AC quantum-vulnerável de longa validade (RSA-2048, até 2046)
- **Ativo:** `internal-pki` · **Categoria:** Exposição quântica — autenticação · **P×I:** 4×5 · **Regra:** `C04`
- **Evidência:** AC 'CN=NovaFin Root CA 2016,O=NovaFin (ficticia),C=BR': válida por mais 20 anos (horizonte assumido de CRQC: 10 anos). Quem conseguir forjar a raiz pode emitir certificados para qualquer serviço.
- **Recomendação:** Planejar raiz de transição (P-384/RSA-3072, validade menor) e raiz PQ (ML-DSA) com cerimônia, HSM compatível e cross-sign.
- **Ação NSA:** 3 — Estruturar ACs / raízes de confiança pós-quânticas · **Horizonte:** Médio prazo (12–36 meses)

#### F-006 · 🟠 Alto (15) — TLS 1.3 não suportado (pré-requisito para PQ híbrido)
- **Ativo:** `corp-web` · **Categoria:** Agilidade / dívida de migração · **P×I:** 3×5 · **Regra:** `T05`
- **Evidência:** Protocolos aceitos: TLSv1.2.
- **Recomendação:** Atualizar a pilha TLS / produto para suportar TLS 1.3.
- **Ação NSA:** 5 — Atualizar produtos para habilitar PQC (cobrar fornecedores) · **Horizonte:** Curto prazo (3–12 meses)

#### F-007 · 🟠 Alto (15) — Transporte de chave RSA aceito (sem forward secrecy)
- **Ativo:** `legacy-portal` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×3 · **Regra:** `T03`
- **Evidência:** Handshake com cipher kRSA bem-sucedido: a chave de sessão viaja cifrada com a chave RSA do certificado — quem gravar o tráfego e um dia obtiver/quebrar essa chave decifra TODAS as sessões. Mosca: X=7 + Y=4 = 11 anos vs Z=10 (premissa).
- **Recomendação:** Remover suites de troca de chave RSA estática; exigir (EC)DHE já e grupo híbrido PQ em seguida.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-008 · 🟠 Alto (15) — Troca de chaves 100% clássica (sem ML-KEM híbrido)
- **Ativo:** `legacy-portal` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 5×3 · **Regra:** `T04`
- **Evidência:** Grupo negociado: RSA-key-transport (TLS 1.3 indisponível — grupos híbridos impossíveis). Mosca: X=7 + Y=4 = 11 anos vs Z=10 (premissa). Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.2/TLS1.2 ECDHE/RSA. testssl.sh FS_KEMs: "No KEMs offered, no PQ safe key exchange".
- **Recomendação:** Produto não suporta PQ: isolar, encurtar retenção de dados trafegados, terminar TLS em proxy PQ e exigir roadmap do fornecedor (sistema na triagem).
- **Ação NSA:** 6 — Triar sistemas que ainda não podem migrar · **Horizonte:** Curto prazo (3–12 meses)

#### F-009 · 🟠 Alto (15) — Cliente TLS de saída aceita versão legada
- **Ativo:** `payments-api-code` · **Categoria:** Risco clássico atual · **P×I:** 3×5 · **Regra:** `K05`
- **Evidência:** config/settings.yaml:6 (TLS mínimo legado)
- **Recomendação:** Fixar min_version TLSv1.2 (ideal 1.3) nas conexões de saída.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-010 · 🟠 Alto (15) — 2 chave(s) privada(s) junto ao código da aplicação
- **Ativo:** `payments-api-code` · **Categoria:** Risco clássico atual · **P×I:** 3×5 · **Regra:** `K07`
- **Evidência:** payments-api/keys/ecdh_static_p256.pem (ECDSA P-256), payments-api/keys/jwt_signing_rs256.pem (RSA-2048)
- **Recomendação:** Mover para cofre/HSM (KMS), remover do repositório e rotacionar.
- **Ação NSA:** 1 — Inventariar o uso de criptografia · **Horizonte:** Imediato (0–3 meses)

#### F-011 · 🟠 Alto (15) — Raiz de confiança embutida na aplicação (bloqueia rotação de PKI)
- **Ativo:** `payments-api-code` · **Categoria:** Agilidade / dívida de migração · **P×I:** 3×5 · **Regra:** `K08`
- **Evidência:** payments-api/keys/trusted_root_2016.crt → 'CN=NovaFin Root CA 2016' (RSA-2048, até 2046)
- **Recomendação:** Ler a raiz de um trust store gerenciado (não do repositório) e incluir a nova raiz P-384/ML-DSA antes de descomissionar a antiga.
- **Ação NSA:** 3 — Estruturar ACs / raízes de confiança pós-quânticas · **Horizonte:** Curto prazo (3–12 meses)

#### F-012 · 🟠 Alto (12) — Chave RSA-1024 (abaixo do mínimo clássico)
- **Ativo:** `legacy-portal` · **Categoria:** Risco clássico atual · **P×I:** 4×3 · **Regra:** `C01`
- **Evidência:** Certificado 'CN=legacy-portal.novafin.lab,O=NovaFin (ficticia),C=BR': RSA-1024.
- **Recomendação:** Reemitir com ECDSA P-384 ou RSA-3072.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Imediato (0–3 meses)

#### F-013 · 🟠 Alto (12) — Protocolos legados habilitados: TLSv1, TLSv1.1
- **Ativo:** `legacy-portal` · **Categoria:** Risco clássico atual · **P×I:** 4×3 · **Regra:** `T01`
- **Evidência:** Handshakes bem-sucedidos com TLSv1, TLSv1.1 (s_client).
- **Recomendação:** Desabilitar TLS 1.0/1.1; aceitar no mínimo TLS 1.2 (ideal: só TLS 1.3).
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-014 · 🟠 Alto (12) — TLS 1.3 não suportado (pré-requisito para PQ híbrido)
- **Ativo:** `legacy-portal` · **Categoria:** Agilidade / dívida de migração · **P×I:** 4×3 · **Regra:** `T05`
- **Evidência:** Protocolos aceitos: TLSv1, TLSv1.1, TLSv1.2.
- **Recomendação:** Registrar exceção formal com plano de substituição e controles compensatórios.
- **Ação NSA:** 6 — Triar sistemas que ainda não podem migrar · **Horizonte:** Curto prazo (3–12 meses)

#### F-015 · 🟠 Alto (12) — KEX SSH com SHA-1 oferecido
- **Ativo:** `vpn-ssh` · **Categoria:** Risco clássico atual · **P×I:** 3×4 · **Regra:** `S01`
- **Evidência:** KEXINIT: diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1
- **Recomendação:** Remover *-sha1 de KexAlgorithms.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-016 · 🟡 Médio (9) — Assinatura com hash fraco (sha1WithRSAEncryption)
- **Ativo:** `legacy-portal` · **Categoria:** Risco clássico atual · **P×I:** 3×3 · **Regra:** `C02`
- **Evidência:** Certificado 'CN=legacy-portal.novafin.lab,O=NovaFin (ficticia),C=BR'.
- **Recomendação:** Reemitir com SHA-384 (ou SHA-256 no mínimo).
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Imediato (0–3 meses)

#### F-017 · 🟡 Médio (9) — Cifras fracas/obsoletas aceitas (3)
- **Ativo:** `legacy-portal` · **Categoria:** Risco clássico atual · **P×I:** 3×3 · **Regra:** `T02`
- **Evidência:** Nmap ssl-enum-ciphers: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA
- **Recomendação:** Restringir a suites AEAD (AES-256-GCM / CHACHA20-POLY1305) com ECDHE.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-018 · 🟡 Médio (9) — Hash/assinatura com MD5 ou SHA-1
- **Ativo:** `payments-api-code` · **Categoria:** Risco clássico atual · **P×I:** 3×3 · **Regra:** `K03`
- **Evidência:** src/legacy_utils.py:6 (MD5); src/legacy_utils.py:10 (SHA-1); src/webhook-signer.js:7 (RSA-SHA1 signature)
- **Recomendação:** Substituir por SHA-256/SHA-384 (SHA-3 onde aplicável).
- **Ação NSA:** 1 — Inventariar o uso de criptografia · **Horizonte:** Imediato (0–3 meses)

#### F-019 · 🟡 Médio (9) — Algoritmos fixos espalhados em 6 arquivos (baixa agilidade)
- **Ativo:** `payments-api-code` · **Categoria:** Agilidade / dívida de migração · **P×I:** 3×3 · **Regra:** `K06`
- **Evidência:** config/settings.yaml, src/legacy_utils.py, src/partner_link.py, src/tokens.py, src/vault.py, src/webhook-signer.js
- **Recomendação:** Centralizar criptografia num módulo/serviço com algoritmo configurável (crypto-agility) e registrar no CBOM.
- **Ação NSA:** 1 — Inventariar o uso de criptografia · **Horizonte:** Curto prazo (3–12 meses)

#### F-020 · 🟡 Médio (8) — Autenticação do serviço depende de ECDSA P-256
- **Ativo:** `api-gateway` · **Categoria:** Exposição quântica — autenticação · **P×I:** 2×4 · **Regra:** `C03`
- **Evidência:** Certificado 'CN=api-gateway.novafin.lab,O=NovaFin (ficticia),C=BR': sha256WithRSAEncryption, validade 825 dias. Sem efeito retroativo: o risco só se materializa quando houver CRQC.
- **Recomendação:** Encurtar validade + automatizar reemissão (agilidade); migrar para ML-DSA quando o ecossistema de clientes suportar.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

#### F-021 · 🟡 Médio (8) — ECDSA P-256 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072)
- **Ativo:** `api-gateway` · **Categoria:** Agilidade / dívida de migração · **P×I:** 2×4 · **Regra:** `C06`
- **Evidência:** Certificado 'CN=api-gateway.novafin.lab,O=NovaFin (ficticia),C=BR'.
- **Recomendação:** Ao reemitir, adotar P-384/SHA-384 ou RSA-3072 como base de transição.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Curto prazo (3–12 meses)

#### F-022 · 🟡 Médio (8) — Autenticação do serviço depende de RSA-2048
- **Ativo:** `corp-web` · **Categoria:** Exposição quântica — autenticação · **P×I:** 2×4 · **Regra:** `C03`
- **Evidência:** Certificado 'CN=corp-web.novafin.lab,O=NovaFin (ficticia),C=BR': sha256WithRSAEncryption, validade 825 dias. Sem efeito retroativo: o risco só se materializa quando houver CRQC.
- **Recomendação:** Encurtar validade + automatizar reemissão (agilidade); migrar para ML-DSA quando o ecossistema de clientes suportar.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

#### F-023 · 🟡 Médio (8) — RSA-2048 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072)
- **Ativo:** `corp-web` · **Categoria:** Agilidade / dívida de migração · **P×I:** 2×4 · **Regra:** `C06`
- **Evidência:** Certificado 'CN=corp-web.novafin.lab,O=NovaFin (ficticia),C=BR'.
- **Recomendação:** Ao reemitir, adotar P-384/SHA-384 ou RSA-3072 como base de transição.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Curto prazo (3–12 meses)

#### F-024 · 🟡 Médio (8) — RSA-2048 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072)
- **Ativo:** `internal-pki` · **Categoria:** Agilidade / dívida de migração · **P×I:** 2×4 · **Regra:** `C06`
- **Evidência:** AC 'CN=NovaFin Root CA 2016,O=NovaFin (ficticia),C=BR'.
- **Recomendação:** Ao reemitir, adotar P-384/SHA-384 ou RSA-3072 como base de transição.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Curto prazo (3–12 meses)

#### F-025 · 🟡 Médio (8) — Assinaturas RSA/ECDSA na aplicação (JWT, webhooks)
- **Ativo:** `payments-api-code` · **Categoria:** Exposição quântica — autenticação · **P×I:** 2×4 · **Regra:** `K02`
- **Evidência:** config/settings.yaml:3 (JWT alg em config); src/tokens.py:13 (JWT RSA/ECDSA signature); src/webhook-signer.js:4 (RSA keygen); src/webhook-signer.js:7 (RSA-SHA1 signature)
- **Recomendação:** Isolar a escolha de algoritmo em configuração/biblioteca; planejar ML-DSA (FIPS 204) para tokens internos.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

#### F-026 · 🟡 Médio (8) — Host key / cifras / MACs legados
- **Ativo:** `vpn-ssh` · **Categoria:** Risco clássico atual · **P×I:** 2×4 · **Regra:** `S03`
- **Evidência:** ssh-rsa, aes128-cbc, aes256-cbc, hmac-sha1
- **Recomendação:** Usar ssh-ed25519/ECDSA P-384, cifras AEAD e MACs *-etm SHA-2.
- **Ação NSA:** 2 — Migrar serviços para TLS 1.3 com PQ habilitado · **Horizonte:** Imediato (0–3 meses)

#### F-027 · 🟡 Médio (6) — Certificado de servidor autoassinado
- **Ativo:** `legacy-portal` · **Categoria:** Risco clássico atual · **P×I:** 2×3 · **Regra:** `C05`
- **Evidência:** Certificado 'CN=legacy-portal.novafin.lab,O=NovaFin (ficticia),C=BR': sem cadeia de confiança verificável (facilita MITM / treina usuários a ignorar alertas).
- **Recomendação:** Emitir pela AC interna e distribuir a raiz aos clientes.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Imediato (0–3 meses)

#### F-028 · 🔵 Baixo (4) — Autenticação do serviço depende de RSA-1024
- **Ativo:** `legacy-portal` · **Categoria:** Exposição quântica — autenticação · **P×I:** 2×2 · **Regra:** `C03`
- **Evidência:** Certificado 'CN=legacy-portal.novafin.lab,O=NovaFin (ficticia),C=BR': sha1WithRSAEncryption, validade 3650 dias. Sem efeito retroativo: o risco só se materializa quando houver CRQC.
- **Recomendação:** Encurtar validade + automatizar reemissão (agilidade); migrar para ML-DSA quando o ecossistema de clientes suportar.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

#### F-029 · 🔵 Baixo (4) — Nenhum KEX híbrido pós-quântico
- **Ativo:** `vpn-ssh` · **Categoria:** Exposição quântica — confidencialidade (HNDL) · **P×I:** 1×4 · **Regra:** `S02`
- **Evidência:** KEX oferecidos: diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1, ecdh-sha2-nistp256, diffie-hellman-group14-sha256. Mosca: X=3 + Y=1 = 4 anos vs Z=10 (premissa).
- **Recomendação:** Habilitar mlkem768x25519-sha256 (OpenSSH ≥ 9.9) ou sntrup761x25519-sha512 (≥ 9.0) em primeiro lugar.
- **Ação NSA:** 5 — Atualizar produtos para habilitar PQC (cobrar fornecedores) · **Horizonte:** Curto prazo (3–12 meses)

#### F-030 · 🔵 Baixo (3) — AES-128 em dados de longa retenção (margem reduzida por Grover)
- **Ativo:** `payments-api-code` · **Categoria:** Agilidade / dívida de migração · **P×I:** 1×3 · **Regra:** `K04`
- **Evidência:** config/settings.yaml:9 (AES-128 em config); src/vault.py:17 (AES-128)
- **Recomendação:** Padronizar AES-256 para dados de longa retenção.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

#### F-031 · 🔵 Baixo (3) — Host keys clássicas (assinatura quantum-vulnerável)
- **Ativo:** `vpn-ssh` · **Categoria:** Exposição quântica — autenticação · **P×I:** 1×3 · **Regra:** `S06`
- **Evidência:** Host keys: ECDSA-256, RSA-2048. Sem efeito retroativo.
- **Recomendação:** Acompanhar suporte a assinaturas PQ no OpenSSH; manter rotação de host keys.
- **Ação NSA:** 4 — Substituir certificados e reassinar software/firmware · **Horizonte:** Médio prazo (12–36 meses)

## 4. Remediation

Alterações aplicadas (arquivos em `lab/services/*/remediated` e `lab/pki/gen_pki.sh`):

| Ativo | Antes | Depois |
|---|---|---|
| `corp-web` | TLS 1.2, ECDHE P-256 + RSA estático aceito, RSA-2048 | TLS 1.3 só; X25519MLKEM768 › SecP384r1MLKEM1024 › X25519 (fallback); ECDSA P-384 |
| `api-gateway` | TLS 1.2/1.3, X25519/P-256, ECDSA P-256 | TLS 1.3 só; **somente** grupos híbridos (perfil estrito M2M); ECDSA P-384 |
| `legacy-portal` | TLS 1.0–1.2, RSA estático, 3DES, RSA-1024/SHA-1 autoassinado | **Sistema travado:** TLS 1.2 ECDHE P-384 + AES-256-GCM, ECDSA P-384; exceção formal + plano |
| `vpn-ssh` | group14-sha1, gex-sha1, ssh-rsa, CBC, hmac-sha1, sem PQ | KEX híbrido primeiro (sntrup761x25519 / mlkem768x25519 conforme versão), Ed25519/P-384, AEAD, ETM |
| PKI | Raiz RSA-2048 válida até 2046 | Raiz de transição G2 ECDSA P-384 (4 anos) + raiz **ML-DSA-65** (PoC) |
| `pq-internal` (novo) | — | Canal interno ML-DSA-65 + X25519MLKEM768 (PoC “PQ completo”) |
| `payments-api` | RSA-OAEP, ECDH estático, RS256, MD5/SHA-1, AES-128 | **Plano** de migração (docs/06) — código não alterado no lab |

## 5. Validação (nova varredura)

**19 verificações passaram**, 0 falharam e 2 são exceções documentadas. Score total de risco: **370 → 153 (−58,6%)**.

| Ativo | Verificação | Antes | Depois | Resultado |
|---|---|---|---|---|
| `legacy-portal` | TLS 1.0/1.1 desabilitados | ❌ | ✅ | ✅ PASSA |
| `legacy-portal` | Sem troca de chave RSA estática | ❌ | ✅ | ✅ PASSA |
| `legacy-portal` | TLS 1.3 habilitado | ❌ | ❌ | ⚠️ EXCEÇÃO |
| `legacy-portal` | Grupo híbrido PQ negociado por padrão | ❌ | ❌ | ⚠️ EXCEÇÃO |
| `legacy-portal` | Certificado ≥ CNSA 1.0 interino ou PQ | ❌ | ✅ | ✅ PASSA |
| `legacy-portal` | Assinatura do certificado sem SHA-1/MD5 | ❌ | ✅ | ✅ PASSA |
| `corp-web` | TLS 1.0/1.1 desabilitados | ✅ | ✅ | ✅ PASSA |
| `corp-web` | Sem troca de chave RSA estática | ❌ | ✅ | ✅ PASSA |
| `corp-web` | TLS 1.3 habilitado | ❌ | ✅ | ✅ PASSA |
| `corp-web` | Grupo híbrido PQ negociado por padrão | ❌ | ✅ | ✅ PASSA |
| `corp-web` | Certificado ≥ CNSA 1.0 interino ou PQ | ❌ | ✅ | ✅ PASSA |
| `corp-web` | Assinatura do certificado sem SHA-1/MD5 | ✅ | ✅ | ✅ PASSA |
| `api-gateway` | TLS 1.0/1.1 desabilitados | ✅ | ✅ | ✅ PASSA |
| `api-gateway` | Sem troca de chave RSA estática | ✅ | ✅ | ✅ PASSA |
| `api-gateway` | TLS 1.3 habilitado | ✅ | ✅ | ✅ PASSA |
| `api-gateway` | Grupo híbrido PQ negociado por padrão | ❌ | ✅ | ✅ PASSA |
| `api-gateway` | Certificado ≥ CNSA 1.0 interino ou PQ | ❌ | ✅ | ✅ PASSA |
| `api-gateway` | Assinatura do certificado sem SHA-1/MD5 | ✅ | ✅ | ✅ PASSA |
| `vpn-ssh` | Sem KEX com SHA-1 | ❌ | ✅ | ✅ PASSA |
| `vpn-ssh` | KEX híbrido PQ preferido | ❌ | ✅ | ✅ PASSA |
| `vpn-ssh` | Sem ssh-rsa / CBC / hmac-sha1 | ❌ | ✅ | ✅ PASSA |

### 5.1 Controles pós-quânticos verificados

| Ativo | Controle PQ verificado | Evidência |
|---|---|---|
| `api-gateway` | Troca de chaves híbrida PQ negociada por padrão (X25519MLKEM768) | Grupos PQ aceitos: X25519MLKEM768, SecP384r1MLKEM1024. Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.3/X25519MLKEM768. testssl.sh FS_KEMs: "X25519MLKEM768 SecP384r1MLKEM1024". |
| `corp-web` | Troca de chaves híbrida PQ negociada por padrão (X25519MLKEM768) | Grupos PQ aceitos: X25519MLKEM768, SecP384r1MLKEM1024. Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.3/X25519MLKEM768, TLSv1.3/x25519. testssl.sh FS_KEMs: "X25519MLKEM768 SecP384r1MLKEM1024". |
| `internal-pki` | Autenticação pós-quântica (ML-DSA-65) | AC 'CN=NovaFin PQ Root CA (ML-DSA-65) - PoC,O=NovaFin (ficticia),C=BR'. |
| `pq-internal` | Autenticação pós-quântica (ML-DSA-65) | Certificado 'CN=pq-internal.novafin.lab,O=NovaFin (ficticia),C=BR'. |
| `pq-internal` | Troca de chaves híbrida PQ negociada por padrão (X25519MLKEM768) | Grupos PQ aceitos: X25519MLKEM768, SecP384r1MLKEM1024. Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu TLSv1.3/X25519MLKEM768. testssl.sh FS_KEMs: "X25519MLKEM768 SecP384r1MLKEM1024". |
| `vpn-ssh` | KEX híbrido PQ preferido (sntrup761x25519-sha512@openssh.com) | KEXINIT: sntrup761x25519-sha512@openssh.com, curve25519-sha256. |

### 5.1.1 Pontos cegos das ferramentas clássicas

Endpoints só-TLS 1.3 / só-PQ quebram premissas de scanners clássicos. Sem um cliente com ML-KEM, esses serviços pareceriam **inacessíveis ou com erro** — e não **mais seguros**.

| Ativo | Ferramenta | Comportamento observado |
|---|---|---|
| `corp-web` | Nmap ssl-enum-ciphers | Sem resultado (serviço identificado como `nginx 1.28.0`); sonda PQ confirmou TLSv1.3 / X25519MLKEM768 |
| `corp-web` | testssl.sh `FS_TLS13_sig_algs` | CRITICAL sem texto de achado — falha da sonda; s_client confirmou TLSv1.3, grupo `X25519MLKEM768`, assinatura `ecdsa_secp384r1_sha384` |
| `api-gateway` | Nmap ssl-enum-ciphers | Sem resultado (serviço identificado como `cirrossp`); sonda PQ confirmou TLSv1.3 / X25519MLKEM768 |
| `api-gateway` | testssl.sh `FS_ECDHE_curves` | MEDIUM sem texto de achado — falha da sonda; s_client confirmou TLSv1.3, grupo `X25519MLKEM768`, assinatura `ecdsa_secp384r1_sha384` |
| `api-gateway` | testssl.sh `FS_TLS13_sig_algs` | CRITICAL sem texto de achado — falha da sonda; s_client confirmou TLSv1.3, grupo `X25519MLKEM768`, assinatura `ecdsa_secp384r1_sha384` |
| `pq-internal` | Nmap ssl-enum-ciphers | Sem resultado (serviço identificado como `unknown`); sonda PQ confirmou TLSv1.3 / X25519MLKEM768 |
| `pq-internal` | testssl.sh `FS_ECDHE_curves` | MEDIUM sem texto de achado — falha da sonda; s_client confirmou TLSv1.3, grupo `X25519MLKEM768`, assinatura `mldsa65` |
| `pq-internal` | testssl.sh `FS_TLS13_sig_algs` | CRITICAL sem texto de achado — falha da sonda; s_client confirmou TLSv1.3, grupo `X25519MLKEM768`, assinatura `mldsa65` |

### 5.2 Prontidão por ativo

| Ativo | Antes | Depois | Score antes → depois |
|---|---|---|---|
| `legacy-portal` | Vulnerável hoje | Clássico robusto (sem PQ) | 94 → 29 |
| `corp-web` | Clássico robusto (sem PQ) | PQ híbrido na troca de chaves | 81 → 8 |
| `api-gateway` | Clássico robusto (sem PQ) | PQ híbrido na troca de chaves | 41 → 4 |
| `vpn-ssh` | Vulnerável hoje | PQ híbrido na troca de chaves | 27 → 3 |
| `pq-internal` | — | PQ completo (KEX + autenticação) | — → 0 |
| `payments-api-code` | n/a | n/a | 99 → 99 |
| `internal-pki` | n/a | n/a | 28 → 10 |

![Score por ativo](img/score-por-ativo.png)

### 5.3 Riscos residuais (pós-remediação)

| ID | Nível | Score | Ativo | Achado | Cat. |
|---|---|---|---|---|---|
| F-001 | 🔴 Crítico | 25 | `payments-api-code` | Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção | HNDL |
| F-002 | 🟠 Alto | 15 | `legacy-portal` | Troca de chaves 100% clássica (sem ML-KEM híbrido) | HNDL |
| F-003 | 🟠 Alto | 15 | `payments-api-code` | Cliente TLS de saída aceita versão legada | CLASSICO |
| F-004 | 🟠 Alto | 15 | `payments-api-code` | 2 chave(s) privada(s) junto ao código da aplicação | CLASSICO |
| F-005 | 🟠 Alto | 15 | `payments-api-code` | Raiz de confiança embutida na aplicação (bloqueia rotação de PKI) | AGIL |
| F-006 | 🟠 Alto | 12 | `legacy-portal` | TLS 1.3 não suportado (pré-requisito para PQ híbrido) | AGIL |
| F-007 | 🟡 Médio | 10 | `internal-pki` | Raiz/AC quantum-vulnerável de longa validade (ECDSA P-384, até 2030) | AUTH |
| F-008 | 🟡 Médio | 9 | `payments-api-code` | Hash/assinatura com MD5 ou SHA-1 | CLASSICO |
| F-009 | 🟡 Médio | 9 | `payments-api-code` | Algoritmos fixos espalhados em 6 arquivos (baixa agilidade) | AGIL |
| F-010 | 🟡 Médio | 8 | `payments-api-code` | Assinaturas RSA/ECDSA na aplicação (JWT, webhooks) | AUTH |
| F-011 | 🔵 Baixo | 4 | `api-gateway` | Autenticação do serviço depende de ECDSA P-384 | AUTH |
| F-012 | 🔵 Baixo | 4 | `corp-web` | Autenticação do serviço depende de ECDSA P-384 | AUTH |
| F-013 | 🔵 Baixo | 4 | `corp-web` | Fallback clássico aceito (perfil de transição) | AGIL |
| F-014 | 🔵 Baixo | 3 | `payments-api-code` | AES-128 em dados de longa retenção (margem reduzida por Grover) | AGIL |
| F-015 | 🔵 Baixo | 3 | `vpn-ssh` | Host keys clássicas (assinatura quantum-vulnerável) | AUTH |
| F-016 | 🔵 Baixo | 2 | `legacy-portal` | Autenticação do serviço depende de ECDSA P-384 | AUTH |

Inventário pós-remediação: [`inventario-remediado.md`](inventario-remediado.md) · CBOM: [`cbom-remediado.json`](cbom-remediado.json) · achados em CSV: `achados-*.csv`.

## 6. Mapeamento para as ações imediatas da NSA (dez/2026)

| # | Ação |
|---|---|
| 1 | Inventariar o uso de criptografia |
| 2 | Migrar serviços para TLS 1.3 com PQ habilitado |
| 3 | Estruturar ACs / raízes de confiança pós-quânticas |
| 4 | Substituir certificados e reassinar software/firmware |
| 5 | Atualizar produtos para habilitar PQC (cobrar fornecedores) |
| 6 | Triar sistemas que ainda não podem migrar |

| Ação | Achados baseline relacionados |
|---|---|
| 1 — Inventariar o uso de criptografia | F-010, F-018, F-019 |
| 2 — Migrar serviços para TLS 1.3 com PQ habilitado | F-001, F-002, F-003, F-007, F-009, F-013, F-015, F-017, F-026 |
| 3 — Estruturar ACs / raízes de confiança pós-quânticas | F-005, F-011 |
| 4 — Substituir certificados e reassinar software/firmware | F-012, F-016, F-020, F-021, F-022, F-023, F-024, F-025, F-027, F-028, F-030, F-031 |
| 5 — Atualizar produtos para habilitar PQC (cobrar fornecedores) | F-004, F-006, F-029 |
| 6 — Triar sistemas que ainda não podem migrar | F-008, F-014 |

## 7. Limitações

- Ambiente de laboratório com empresa fictícia; volumes, clientes e tráfego reais não foram modelados.
- A probabilidade quântica depende da premissa Z (horizonte de CRQC). Mudar Z muda a priorização — rode `pqcscan assess --crqc-horizon N` para análise de sensibilidade.
- O scanner de código é baseado em regras (regex): não substitui análise semântica/SAST e pode ter falsos negativos (criptografia em bibliotecas de terceiros, HSM, KMS em nuvem).
- Assinaturas pós-quânticas em TLS público (ML-DSA em certificados de navegador) ainda não são suportadas pelo ecossistema; a PoC ML-DSA é restrita a clientes controlados.

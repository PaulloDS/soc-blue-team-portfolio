# Matriz de riscos

Risco = Probabilidade × Impacto (1–5). Células = nº de achados.

## Baseline

| Prob. \ Impacto | I1 | I2 | I3 | I4 | I5 |
|---|---|---|---|---|---|
| **P5** | · | · | 🟠 2 | · | 🔴 4 |
| **P4** | · | · | 🟠 3 | · | 🔴 1 |
| **P3** | · | · | 🟡 4 | 🟠 1 | 🟠 4 |
| **P2** | · | 🔵 1 | 🟡 1 | 🟡 7 | · |
| **P1** | · | · | 🔵 2 | 🔵 1 | · |

| ID | Nível | Score | Ativo | Achado | Cat. |
|---|---|---|---|---|---|
| F-001 | 🔴 Crítico | 25 | `api-gateway` | Troca de chaves 100% clássica (sem ML-KEM híbrido) | HNDL |
| F-002 | 🔴 Crítico | 25 | `corp-web` | Transporte de chave RSA aceito (sem forward secrecy) | HNDL |
| F-003 | 🔴 Crítico | 25 | `corp-web` | Troca de chaves 100% clássica (sem ML-KEM híbrido) | HNDL |
| F-004 | 🔴 Crítico | 25 | `payments-api-code` | Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção | HNDL |
| F-005 | 🔴 Crítico | 20 | `internal-pki` | Raiz/AC quantum-vulnerável de longa validade (RSA-2048, até 2046) | AUTH |
| F-006 | 🟠 Alto | 15 | `corp-web` | TLS 1.3 não suportado (pré-requisito para PQ híbrido) | AGIL |
| F-007 | 🟠 Alto | 15 | `legacy-portal` | Transporte de chave RSA aceito (sem forward secrecy) | HNDL |
| F-008 | 🟠 Alto | 15 | `legacy-portal` | Troca de chaves 100% clássica (sem ML-KEM híbrido) | HNDL |
| F-009 | 🟠 Alto | 15 | `payments-api-code` | Cliente TLS de saída aceita versão legada | CLASSICO |
| F-010 | 🟠 Alto | 15 | `payments-api-code` | 2 chave(s) privada(s) junto ao código da aplicação | CLASSICO |
| F-011 | 🟠 Alto | 15 | `payments-api-code` | Raiz de confiança embutida na aplicação (bloqueia rotação de PKI) | AGIL |
| F-012 | 🟠 Alto | 12 | `legacy-portal` | Chave RSA-1024 (abaixo do mínimo clássico) | CLASSICO |
| F-013 | 🟠 Alto | 12 | `legacy-portal` | Protocolos legados habilitados: TLSv1, TLSv1.1 | CLASSICO |
| F-014 | 🟠 Alto | 12 | `legacy-portal` | TLS 1.3 não suportado (pré-requisito para PQ híbrido) | AGIL |
| F-015 | 🟠 Alto | 12 | `vpn-ssh` | KEX SSH com SHA-1 oferecido | CLASSICO |
| F-016 | 🟡 Médio | 9 | `legacy-portal` | Assinatura com hash fraco (sha1WithRSAEncryption) | CLASSICO |
| F-017 | 🟡 Médio | 9 | `legacy-portal` | Cifras fracas/obsoletas aceitas (3) | CLASSICO |
| F-018 | 🟡 Médio | 9 | `payments-api-code` | Hash/assinatura com MD5 ou SHA-1 | CLASSICO |
| F-019 | 🟡 Médio | 9 | `payments-api-code` | Algoritmos fixos espalhados em 6 arquivos (baixa agilidade) | AGIL |
| F-020 | 🟡 Médio | 8 | `api-gateway` | Autenticação do serviço depende de ECDSA P-256 | AUTH |
| F-021 | 🟡 Médio | 8 | `api-gateway` | ECDSA P-256 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072) | AGIL |
| F-022 | 🟡 Médio | 8 | `corp-web` | Autenticação do serviço depende de RSA-2048 | AUTH |
| F-023 | 🟡 Médio | 8 | `corp-web` | RSA-2048 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072) | AGIL |
| F-024 | 🟡 Médio | 8 | `internal-pki` | RSA-2048 abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072) | AGIL |
| F-025 | 🟡 Médio | 8 | `payments-api-code` | Assinaturas RSA/ECDSA na aplicação (JWT, webhooks) | AUTH |
| F-026 | 🟡 Médio | 8 | `vpn-ssh` | Host key / cifras / MACs legados | CLASSICO |
| F-027 | 🟡 Médio | 6 | `legacy-portal` | Certificado de servidor autoassinado | CLASSICO |
| F-028 | 🔵 Baixo | 4 | `legacy-portal` | Autenticação do serviço depende de RSA-1024 | AUTH |
| F-029 | 🔵 Baixo | 4 | `vpn-ssh` | Nenhum KEX híbrido pós-quântico | HNDL |
| F-030 | 🔵 Baixo | 3 | `payments-api-code` | AES-128 em dados de longa retenção (margem reduzida por Grover) | AGIL |
| F-031 | 🔵 Baixo | 3 | `vpn-ssh` | Host keys clássicas (assinatura quantum-vulnerável) | AUTH |

## Pós-remediação

| Prob. \ Impacto | I1 | I2 | I3 | I4 | I5 |
|---|---|---|---|---|---|
| **P5** | · | · | 🟠 1 | · | 🔴 1 |
| **P4** | · | · | 🟠 1 | · | · |
| **P3** | · | · | 🟡 2 | · | 🟠 3 |
| **P2** | · | 🔵 1 | · | 🟡 1 | 🟡 1 |
| **P1** | · | 🔵 1 | 🔵 2 | 🔵 2 | · |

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

![Matriz](img/matriz-de-riscos.png)

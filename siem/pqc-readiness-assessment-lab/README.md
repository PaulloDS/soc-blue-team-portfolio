# 🔐 Post-Quantum Cryptography Readiness Assessment Lab

![OpenSSL](https://img.shields.io/badge/OpenSSL-3.5_(ML--KEM%20%7C%20ML--DSA)-721412?logo=openssl&logoColor=white)
![NIST](https://img.shields.io/badge/NIST-FIPS_203%20%7C%20204-0b3d91)
![CBOM](https://img.shields.io/badge/CBOM-CycloneDX_1.6-4c1)
![Tests](https://img.shields.io/badge/pytest-37_passed-success)
![License](https://img.shields.io/badge/license-MIT-green)

Avaliação de **exposição criptográfica** em uma infraestrutura de laboratório (empresa fictícia **NovaFin**):
identifica dependências criptográficas, mede o quanto cada uma está preparada para a **transição pós-quântica**,
classifica os riscos, aplica a remediação e **prova com nova varredura** o que mudou.

> **Avaliação de prontidão, não declaração de comprometimento.** Encontrar RSA ou ECC não é encontrar uma
> vulnerabilidade explorável hoje. O projeto separa **risco clássico atual**, **exposição quântica de
> confidencialidade** (*harvest now, decrypt later*), **exposição de autenticação** e **dívida de agilidade** —
> e pontua cada uma de forma diferente.

---

## 📊 Resultado (varreduras reais do lab)

| | Baseline | Pós-remediação |
|---|---|---|
| Achados de risco | 31 | 16 |
| 🔴 Críticos | 5 | 1 |
| Exposições *harvest now, decrypt later* | 7 | 2 |
| Serviços de rede com troca de chaves híbrida PQ | 0 / 4 | 4 / 5 |
| Score total de risco | 370 | 153 **(−58,6%)** |
| Verificações de validação | — | **19 passam · 0 falham · 2 exceções documentadas** |

![Matriz de riscos](reports/img/matriz-de-riscos.png)

## 🧭 Como funciona — três etapas

```
 1. DISCOVERY                         2. ASSESSMENT                        3. REMEDIATION
 ─────────────                        ─────────────                        ──────────────
 openssl s_client 3.5 (ML-KEM)  ┐     categoria: CLASSICO | HNDL |         TLS 1.3 + X25519MLKEM768
 SSH KEXINIT                    │     AUTH | AGIL | OK                     SSH sntrup761/mlkem768x25519
 Nmap NSE                       ├──▶  P × I  (P de HNDL via Mosca:   ──▶   PKI P-384 + PoC ML-DSA-65
 testssl.sh                     │     X + Y > Z)                           exceção formal p/ legado
 tshark (captura passiva)       │     matriz de riscos · ações NSA        nova varredura → validação
 code scan + PEM scan           ┘     inventário · CBOM                    relatórios exec. + técnico
```

## 🏗️ Ambiente

| Ativo | Porta | Situação encontrada | Depois |
|---|---|---|---|
| `legacy-portal` | 8443 | TLS 1.0, RSA estático, 3DES, RSA-1024/SHA-1 autoassinado (Nmap: **F**) | TLS 1.2 ECDHE/P-384 · **exceção formal** (produto sem PQ) |
| `corp-web` | 9443 | TLS 1.2, RSA estático aceito, RSA-2048 (Nmap: **A** ← e mesmo assim 0% PQ) | TLS 1.3 · **X25519MLKEM768** · P-384 |
| `api-gateway` | 10443 | TLS 1.3 + X25519 + ECDSA P-256 — "moderno", 0% PQ | TLS 1.3 · **só grupos híbridos** |
| `vpn-ssh` | 2222 | KEX SHA-1, `ssh-rsa`, CBC, sem PQ | **sntrup761x25519** / mlkem768x25519 |
| `pq-internal` | 11443 | — | PoC **ML-DSA-65 + X25519MLKEM768** ("PQ completo") |
| `payments-api` | código | RSA-OAEP no cofre de cartões, ECDH estático, JWT RS256, MD5, chaves no repo | **plano de migração** (ML-KEM híbrido) |
| PKI interna | arquivos | raiz RSA-2048 válida até 2046 | raiz de transição P-384 (4 anos) + raiz ML-DSA |

## 📂 Estrutura

```
pqc-readiness-assessment-lab/
├── lab/
│   ├── docker-compose.yml       # alvos + estação de auditoria (Alpine 3.22 → OpenSSL 3.5)
│   ├── assets.yml               # registro de ativos: dono, criticidade, vida útil do dado (X), migração (Y)
│   ├── pki/gen_pki.sh           # PKI baseline e remediada (inclui ML-DSA-65)
│   ├── services/                # nginx e sshd: baseline/ × remediated/ (diff = mudança auditável)
│   ├── apps/payments-api/       # app fictícia com dependências criptográficas plantadas
│   └── native/run_native.sh     # mesmo lab sem Docker
├── pqcscan/                     # toolkit Python: sondas, parsers, risco, CBOM, validação, relatórios
├── scripts/                     # run_discovery.sh · apply_remediation.sh · run_all.sh
├── results/                     # evidências brutas (nmap, testssl, pcap) + JSONs por cenário
├── reports/                     # relatórios executivo e técnico, inventários, matriz, CBOM, CSV
├── docs/                        # 01 arquitetura → 08 referências
└── tests/                       # pytest offline sobre fixtures de varreduras reais
```

## 🚀 Início rápido

```bash
pip install -r requirements.txt
./scripts/run_all.sh docker      # ou: native (ver docs/02-instalacao.md)
pytest -q                        # 37 testes, não precisam do lab no ar
```

## 📑 Entregáveis

| Entregável | Arquivo |
|---|---|
| Inventário de certificados e algoritmos | [`reports/inventario-baseline.md`](reports/inventario-baseline.md) · [`remediado`](reports/inventario-remediado.md) |
| Análise de configurações TLS | inventário §1 + achados `T*` + [`docs/04-discovery.md`](docs/04-discovery.md) |
| Identificação de dependências criptográficas | inventário §4 + [`reports/cbom-baseline.json`](reports/cbom-baseline.json) (CycloneDX 1.6) |
| Matriz de riscos | [`reports/matriz-de-riscos.md`](reports/matriz-de-riscos.md) · [`achados-*.csv`](reports/achados-baseline.csv) |
| Recomendações de migração | [`docs/06-remediation.md`](docs/06-remediation.md) · roadmap no relatório executivo |
| Relatório executivo | [`reports/relatorio-executivo.md`](reports/relatorio-executivo.md) |
| Relatório técnico | [`reports/relatorio-tecnico.md`](reports/relatorio-tecnico.md) |

## 💡 O que este lab mostra que um scan comum não mostra

- **Nota A ≠ pronto para PQC.** O Nmap deu **A** a um serviço que aceita RSA estático e não tem nenhuma troca de
  chaves pós-quântica.
- **Ferramentas clássicas ficam cegas a PQ.** Depois da remediação, o `ssl-enum-ciphers` não retornou nada para
  endpoints só-TLS 1.3/só-PQ, e o testssl.sh emitiu severidades vazias. Sem um cliente com ML-KEM, o serviço
  parece "quebrado", não "mais seguro" — o relatório registra essas divergências em vez de virar falso achado.
- **PQ tem custo de rede mensurável.** Na captura, o ClientHello com ML-KEM-768 tem **1.515 bytes** contra **294**
  do clássico — relevante para WAF/IDS/middleboxes.
- **Nem tudo se corrige.** O portal de terceiro recebeu endurecimento, exceção formal e plano de saída — e
  continua aparecendo como risco residual.

![Score por ativo](reports/img/score-por-ativo.png)

## 🔗 Relação com o Threat Hunting Lab

Este projeto complementa o [Elastic Threat Hunting & Detection Engineering Lab](../elastic-threat-hunting-detection-lab-main/):
lá, telemetria e detecção de comportamento; aqui, **gestão de exposição criptográfica** — inventário, priorização
por risco e validação de remediação. A captura passiva de handshakes é o ponto de encontro: a mesma ideia de
"detectar criptografia fraca no tráfego" pode virar regra de detecção.

## 📚 Referências

NSA — *Immediate Actions to Push Toward Post-Quantum* (dez/2026) · NIST FIPS 203/204/205 e IR 8547 ·
CISA/NSA/NIST — *Quantum-Readiness: Migration to Post-Quantum Cryptography*. Links e mapeamento das seis ações
da NSA em [`docs/08-referencias.md`](docs/08-referencias.md).

## ⚠️ Uso ético

Laboratório **estritamente educacional**, com empresa e dados **fictícios**, executado em `127.0.0.1`/rede
isolada. Chaves e certificados são gerados localmente e não são versionados. Use as ferramentas apenas em
ambientes que você possui ou está autorizado a testar.

## 📜 Licença

MIT — ver [`LICENSE`](LICENSE).

---
*Autor: Paulo Douglas · segurança ofensiva e defensiva · documentação de aprendizado em público.*

# 01 — Arquitetura do laboratório

## Cenário

**NovaFin** é uma fintech de pagamentos **fictícia**. A escolha não é estética: fintechs guardam dados com
sigilo de longo prazo (PAN de cartões, dados de clientes, contratos com parceiros), o que torna o risco
*harvest now, decrypt later* (HNDL) concreto e permite exercitar a priorização por **vida útil do dado**.

O lab reproduz uma infraestrutura heterogênea, como a de qualquer empresa real: um sistema de terceiro sem
upgrade, um serviço "moderno pelo padrão clássico", um bastion SSH, uma PKI interna e uma aplicação com
criptografia espalhada pelo código.

## Topologia

```
                         ┌──────────────────────── rede pqc-lab (isolada) ────────────────────────┐
                         │                                                                          │
 Estação de auditoria    │  legacy-portal   :8443  nginx   (produto de terceiro, upgradeable=false)  │
 ─────────────────────   │  corp-web        :9443  nginx   (internet banking — crit. 5)              │
 OpenSSL 3.5 (ML-KEM)    │  api-gateway     :10443 nginx   (APIs de pagamento / PCI — crit. 5)       │
 Nmap 7.94 + NSE         │  vpn-ssh         :2222  OpenSSH (bastion de administração)               │
 testssl.sh 3.3dev  ───▶ │  pq-internal     :11443 OpenSSL s_server (PoC PQ, só no cenário remediado)│
 tshark (Wireshark)      │                                                                          │
 pqcscan (Python)        │  lab/apps/payments-api   código + config + chaves (alvo de code scan)    │
                         │  lab/pki/out             PKI interna (raízes, leafs, chaves)             │
                         └──────────────────────────────────────────────────────────────────────────┘
```

Todas as portas são publicadas apenas em `127.0.0.1`.

## Ativos e premissas de negócio

O arquivo [`lab/assets.yml`](../lab/assets.yml) é o **registro de ativos**. O inventário técnico diz *qual*
criptografia existe; o registro diz *quanto ela importa*:

| Ativo | Tipo | Dono | Criticidade | Vida útil do sigilo (X) | Tempo de migração (Y) | Internet | Upgrade? |
|---|---|---|---|---|---|---|---|
| legacy-portal | TLS | TI Parcerias | 3 | 7 anos | 4 anos | sim | **não** |
| corp-web | TLS | Canais Digitais | 5 | 10 anos | 2 anos | sim | sim |
| api-gateway | TLS | Plataforma de Pagamentos | 5 | 10 anos | 2 anos | sim | sim |
| vpn-ssh | SSH | Infraestrutura | 4 | 3 anos | 1 ano | não | sim |
| pq-internal | TLS | Segurança | 2 | 5 anos | 1 ano | não | sim |
| payments-api-code | código | Plataforma de Pagamentos | 5 | 10 anos | 3 anos | — | sim |
| internal-pki | arquivos | Segurança | 5 | 20 anos | 3 anos | — | sim |

`crqc_horizon_years: 10` (o **Z** de Mosca) é uma **premissa de cenário**, não uma previsão. Ela é
configurável e o modelo tem teste de sensibilidade.

## Dois estados versionados

| | Baseline ("como encontrado") | Remediado |
|---|---|---|
| Configs | `lab/services/nginx/baseline/`, `sshd_baseline.conf` | `lab/services/nginx/remediated/`, `sshd_remediated.conf` |
| PKI | raiz RSA-2048 (20 anos), leaf RSA-1024/SHA-1, RSA-2048, ECDSA P-256 | raiz de transição P-384 (4 anos), leafs P-384, raiz + leaf **ML-DSA-65** |
| Subir | `LAB_MODE=baseline docker compose up -d` | `LAB_MODE=remediated docker compose --profile pq up -d` |

Como toda mudança está em arquivo, a remediação é **auditável por diff**:

```bash
diff -ru lab/services/nginx/baseline lab/services/nginx/remediated
```

## Por que OpenSSL 3.5

O OpenSSL 3.5 (LTS) trouxe **ML-KEM, ML-DSA e SLH-DSA** nativos e o grupo híbrido `X25519MLKEM768`.
Ele é necessário em dois lugares:

1. **Servidor** — para oferecer grupos híbridos (as imagens usam Alpine 3.22, que traz OpenSSL 3.5).
2. **Cliente de auditoria** — um scanner com OpenSSL antigo **não consegue oferecer** ML-KEM e, portanto,
   não consegue afirmar se o servidor suporta PQC. O `pqcscan` marca esses casos como `n/v` (não verificável)
   em vez de "não suporta".

## Modo nativo (sem Docker)

`lab/native/run_native.sh` sobe **exatamente as mesmas configurações** com nginx/sshd locais. As evidências
versionadas em `results/` foram coletadas nesse modo (Ubuntu 24.04, nginx 1.28 compilado com OpenSSL 3.5.4,
OpenSSH 9.6). Diferença conhecida: o OpenSSH 9.6 oferece `sntrup761x25519-sha512`; no container (OpenSSH 10.x)
o `entrypoint.sh` habilita também `mlkem768x25519-sha256`.

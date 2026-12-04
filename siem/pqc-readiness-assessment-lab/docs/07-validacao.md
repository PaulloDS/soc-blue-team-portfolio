# 07 — Validação

A validação **nunca** confia na configuração aplicada: ela refaz o Discovery completo (as mesmas quatro
ferramentas) e compara os dois inventários com verificações objetivas (`pqcscan/validate.py`).

## Resultado

**19 verificações PASSAM · 0 FALHAM · 2 EXCEÇÕES documentadas** (TLS 1.3 e PQ no `legacy-portal`).
Score total de risco: **370 → 153 (−58,6%)** · Críticos **5 → 1** · exposições HNDL **7 → 2**.

![Score por ativo](../reports/img/score-por-ativo.png)

| Ativo | Prontidão antes | Prontidão depois |
|---|---|---|
| legacy-portal | Vulnerável hoje | Clássico robusto (exceção formal) |
| corp-web | Clássico robusto | **PQ híbrido** na troca de chaves |
| api-gateway | Clássico robusto | **PQ híbrido** (perfil estrito) |
| vpn-ssh | Vulnerável hoje | **PQ híbrido** (sntrup761x25519) |
| pq-internal | — | **PQ completo** (ML-KEM + ML-DSA) |

## Três fontes para a mesma conclusão

Para o `api-gateway`, por exemplo:

1. **Sonda ativa:** `-groups X25519MLKEM768` ✅, `-groups SecP384r1MLKEM1024` ✅, `-groups X25519` ❌.
2. **testssl.sh:** `FS_KEMs` → `X25519MLKEM768 SecP384r1MLKEM1024`.
3. **Captura passiva:** ServerHello com `key_share = 4588 (X25519MLKEM768)` para o cliente PQ; **nenhum**
   ServerHello para o cliente legado.

## Verificação manual rápida

```bash
openssl35 s_client -connect 127.0.0.1:9443 </dev/null 2>&1 | grep -E 'Negotiated|Cipher is'
#  Negotiated TLS1.3 group: X25519MLKEM768
#  New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384

openssl35 s_client -connect 127.0.0.1:11443 </dev/null 2>&1 | grep -E 'Peer signature|Negotiated'
#  Peer signature type: mldsa65
#  Negotiated TLS1.3 group: X25519MLKEM768
```

## Riscos residuais (aceitos ou planejados)

| Achado | Por que permanece |
|---|---|
| 🔴 `payments-api` K01 — RSA/ECC protegendo dados | código não alterado no lab — **plano** em `06-remediation.md` §7 |
| 🟠 `legacy-portal` T04/T05 — sem TLS 1.3 / sem PQ | produto sem suporte — exceção formal + plano de saída |
| 🟠 `payments-api` K05/K07/K08 | correções de aplicação planejadas (imediato/curto prazo) |
| 🟡 `internal-pki` C04 — raiz de transição clássica | intencional: 4 anos, até a PKI PQ estar pronta |
| 🔵 `corp-web` T07 — fallback X25519 | compatibilidade com clientes antigos; data de corte a definir |

Lista completa: seção 5.3 de [`reports/relatorio-tecnico.md`](../reports/relatorio-tecnico.md).

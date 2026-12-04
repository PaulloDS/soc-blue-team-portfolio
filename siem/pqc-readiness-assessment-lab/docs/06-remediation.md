# 06 — Etapa 3: Remediation

**Objetivo:** aplicar configurações mais seguras, **documentar cada alteração e seus trade-offs**, e deixar
explícito o que não pôde ser corrigido. Aplicação: [`scripts/apply_remediation.sh`](../scripts/apply_remediation.sh).

## 1. corp-web — perfil de **transição**

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519;
# certificado ECDSA P-384 emitido pela raiz de transição G2
```

- Remove TLS 1.2, RSA estático e a dependência de RSA-2048.
- **Híbrido primeiro**: `X25519MLKEM768` combina ML-KEM-768 (FIPS 203) com X25519 — a sessão continua segura se
  **qualquer** um dos dois resistir. É o que navegadores e CDNs já negociam.
- **Trade-off:** o fallback `X25519` mantém clientes antigos funcionando, mas as sessões *desses* clientes seguem
  expostas a HNDL (achado residual T07, Baixo). A data de corte do fallback depende de telemetria real de clientes.

## 2. api-gateway — perfil **estrito** (máquina-a-máquina)

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768;   # nenhum grupo só-clássico
```

- Clientes de API são controlados (SDKs, parceiros com contrato), então é viável **exigir** PQ.
- **Trade-off verificado na captura:** o cliente legado (OpenSSL 3.0) **não obteve ServerHello** — o handshake
  falha. Em produção, isso exige comunicação prévia e janela de migração com parceiros.
- `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024) é a combinação alinhada ao perfil de maior nível; está listada, e o
  `X25519MLKEM768` é aceito por compatibilidade com bibliotecas que ainda não oferecem o par P-384.
- Na prática o grupo negociado foi `X25519MLKEM768`: o cliente OpenSSL 3.5 envia *key share* só desse grupo, e o
  servidor o aceita para evitar um HelloRetryRequest. A ordem do servidor decide apenas quando o cliente oferece
  *key shares* de ambos.

## 3. legacy-portal — sistema **travado** (ação 6 da NSA: triagem)

O produto do fornecedor (simulado) não suporta TLS 1.3 nem ML-KEM. Não dá para "consertar" — dá para
**reduzir** e **formalizar**:

```nginx
ssl_protocols TLSv1.2;
ssl_ciphers "ECDHE-ECDSA-AES256-GCM-SHA384";
ssl_ecdh_curve secp384r1;
```

| Medida | Efeito |
|---|---|
| Só TLS 1.2 + ECDHE + AEAD | elimina TLS 1.0/1.1, 3DES, CBC e **RSA estático** (o pior caso de HNDL) |
| Certificado ECDSA P-384 da raiz G2 | elimina RSA-1024/SHA-1 e o autoassinado |
| Exceção formal | dono, prazo, risco residual aceito (T04/T05 continuam **reportados**) |
| Plano de saída | (a) terminar TLS num proxy reverso PQ à frente do portal; (b) exigir roadmap PQ em contrato; (c) substituir o produto |

Resultado: o ativo sai de **"Vulnerável hoje"** para **"Clássico robusto"** — e o relatório não finge que ele
ficou pronto para PQC.

## 4. vpn-ssh

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```

O `mlkem768x25519-sha256` entra só quando o OpenSSH suporta (≥ 9.9); o script detecta com `ssh -Q kex`.
No modo nativo (OpenSSH 9.6) o KEX preferido verificado foi `sntrup761x25519-sha512@openssh.com`. Host keys
continuam clássicas: o OpenSSH ainda não oferece assinatura PQ — risco `AUTH` residual, sem efeito retroativo.

## 5. PKI

| | Antes | Depois |
|---|---|---|
| Raiz | RSA-2048, válida até 2046 | **Raiz de transição** ECDSA P-384/SHA-384, **4 anos** |
| Leafs | RSA-1024/SHA-1, RSA-2048, ECDSA P-256 (até 825 dias) | ECDSA P-384/SHA-384, **200 dias** |
| PQ | — | **Raiz + leaf ML-DSA-65 (FIPS 204)** — PoC para uso interno |

Decisões:

- **P-384 como base de transição** segue o perfil interino que a NSA aponta para sistemas que ainda não podem
  migrar. Não é "seguro contra quântica" — é o melhor clássico enquanto a PKI PQ amadurece.
- **Validade curta** na raiz de transição é deliberada: ela existe para ser substituída. Isso reduz o achado de
  raiz de **Crítico (20) para Médio (10)**.
- **Validade curta nos leafs** + reemissão automatizada é agilidade criptográfica na prática: quando ML-DSA for
  aceito pelos clientes, a troca vira rotina, não projeto.

## 6. pq-internal — PoC "PQ completo"

```bash
openssl s_server -tls1_3 -groups X25519MLKEM768:SecP384r1MLKEM1024 \
  -cert pq-internal.crt -key pq-internal.key   # ML-DSA-65
```

Verificado na varredura: TLS 1.3, grupo `X25519MLKEM768`, assinatura do servidor `mldsa65`. É o único ativo
com **nível 3** de prontidão. Limite: navegadores ainda não aceitam certificados ML-DSA; o uso é restrito a
clientes controlados (serviço-a-serviço, mTLS interno).

## 7. payments-api — **plano** (código não alterado no lab)

A remediação de código foi deliberadamente deixada como plano: mudar criptografia de aplicação exige testes,
re-cifragem de dados e coordenação com parceiros — e o relatório mostra isso (score do ativo **inalterado**).

| Achado | Ação planejada | Horizonte |
|---|---|---|
| K07 chaves privadas no repositório | mover para KMS/HSM, remover do histórico, rotacionar | Imediato |
| K03 MD5/SHA-1 · K05 TLS mínimo `TLSv1` | SHA-256 · `min_version: TLSv1.2` (ideal 1.3) | Imediato |
| K01 cofre: DEK AES embrulhada com RSA-OAEP | **KEM híbrido**: encapsular a DEK com X25519 + ML-KEM-768 e derivar a KEK por KDF sobre os dois segredos; re-embrulhar as DEKs existentes em lote; AES-256 | Curto prazo |
| K01 ECDH estático com parceiro | híbrido ECDH + ML-KEM, acordado com o banco parceiro | Curto prazo |
| K06 algoritmos espalhados | módulo único de criptografia com algoritmo configurável + registro no CBOM | Curto prazo |
| K08 raiz embutida | trust store gerenciado contendo raiz G2 e raiz PQ | Curto prazo |
| K02 JWT RS256 / webhooks RSA-SHA1 | ES384 agora; ML-DSA para tokens internos quando a biblioteca suportar | Médio prazo |

## Entregável desta etapa

- **Recomendações de migração** — cada achado traz recomendação + ação NSA + horizonte
  ([`reports/relatorio-tecnico.md`](../reports/relatorio-tecnico.md)); roadmap executivo em
  [`reports/relatorio-executivo.md`](../reports/relatorio-executivo.md).

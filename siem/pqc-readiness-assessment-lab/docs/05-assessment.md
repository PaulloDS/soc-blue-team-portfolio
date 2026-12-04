# 05 — Etapa 2: Assessment

**Objetivo:** transformar o inventário em uma lista **priorizada e defensável** de riscos, separando o que é
problema hoje do que é exposição futura. Metodologia: [`03-metodologia-de-risco.md`](03-metodologia-de-risco.md).

```bash
python3 -m pqcscan assess --scenario baseline
python3 -m pqcscan assess --scenario baseline --crqc-horizon 15   # análise de sensibilidade
```

## Resultado do baseline

**31 achados · score total 370 · 5 Críticos · 10 Altos.** Detalhe completo, com evidência e recomendação por
achado: [`reports/relatorio-tecnico.md`](../reports/relatorio-tecnico.md) · CSV:
[`reports/achados-baseline.csv`](../reports/achados-baseline.csv).

![Matriz de riscos](../reports/img/matriz-de-riscos.png)

### Os 5 críticos — e por que são críticos

| Achado | Por quê |
|---|---|
| `api-gateway` — troca de chaves 100% clássica | APIs de pagamento (PCI), dado sigiloso por 10 anos, migração de 2 anos: X+Y = 12 > Z = 10. Tráfego gravado hoje é decifrável dentro do horizonte. |
| `corp-web` — RSA estático aceito | Sem forward secrecy, **uma** chave RSA abre **todas** as sessões gravadas — por roubo hoje ou por Shor amanhã. |
| `corp-web` — troca de chaves 100% clássica | Mesma lógica de Mosca do gateway, ativo de criticidade 5. |
| `payments-api` — RSA-OAEP/ECDH protegendo dados | Quem copiar o banco hoje leva as DEKs embrulhadas em RSA; o dado fica retido por 10 anos. É HNDL **em repouso**, não só em trânsito. |
| `internal-pki` — raiz RSA-2048 até 2046 | Válida 20 anos além de hoje: atravessa qualquer horizonte razoável de CRQC. Forjar a raiz = emitir certificado para qualquer serviço. |

### O que **não** virou crítico (de propósito)

- **Certificados leaf RSA-2048 / ECDSA P-256**: `AUTH` Médio. Assinatura não tem efeito retroativo; com validade
  curta e reemissão automatizada, a troca para ML-DSA pode acompanhar o ecossistema.
- **vpn-ssh sem KEX híbrido**: `HNDL` Baixo — o bastion não é exposto à internet e as credenciais administrativas
  têm vida útil curta (X=3). O problema **clássico** desse ativo (KEX SHA-1) foi classificado como Alto.
- **AES-128**: Grover reduz a margem, mas não quebra. Vira recomendação de padronizar AES-256, não alarme.

Esse é o ponto central do projeto: **o modelo discorda do "tudo que é RSA é vermelho"**, e justifica cada nível.

### Distribuição por categoria (baseline)

| Categoria | Achados |
|---|---|
| `HNDL` (confidencialidade quântica) | 7 |
| `CLASSICO` (risco de hoje) | 10 |
| `AUTH` (autenticação quântica) | 6 |
| `AGIL` (dívida de migração) | 8 |

## Priorização resultante

1. **Imediato (0–3 m):** tudo que é `CLASSICO` (TLS 1.0, RSA-1024/SHA-1, KEX SHA-1, chaves no repositório) +
   remover RSA estático.
2. **Curto prazo (3–12 m):** `HNDL` dos serviços críticos (TLS 1.3 + ML-KEM híbrido), KEX híbrido no SSH,
   *key-wrapping* do cofre para ML-KEM.
3. **Médio prazo (12–36 m):** `AUTH` — PKI de transição e PKI pós-quântica, assinaturas da aplicação.

## Entregáveis desta etapa

- Identificação de dependências criptográficas — inventário seção 4 + achados `K*`
- **Matriz de riscos** — [`reports/matriz-de-riscos.md`](../reports/matriz-de-riscos.md)
- Achados em CSV para importar em planilha/GRC — `reports/achados-*.csv`

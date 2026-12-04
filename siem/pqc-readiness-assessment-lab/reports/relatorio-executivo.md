# Relatório Executivo — Prontidão Pós-Quântica
**NovaFin (fictícia)** · ambiente de laboratório · avaliação baseline + remediação + validação

## Em uma frase

Os serviços avaliados estavam **seguros pelos padrões clássicos em parte, mas 0% preparados para a transição pós-quântica**; após a remediação, **4 de 5 serviços de rede** negociam troca de chaves híbrida pós-quântica e o risco total caiu **58,6%**.

## Números-chave

| Indicador | Baseline | Pós-remediação |
|---|---|---|
| Achados de risco | 31 | 16 |
| 🔴 Críticos | 5 | 1 |
| 🟠 Altos | 10 | 5 |
| Exposições “harvest now, decrypt later” | 7 | 2 |
| Serviços de rede com PQ híbrido | 0 | 4 / 5 |
| Score total de risco | 370 | 153 |

![Matriz de riscos](img/matriz-de-riscos.png)

## O que isso significa (sem jargão)

- **Não há sistema “quebrado” por computação quântica hoje.** O risco é de **calendário**: dados com sigilo de longo prazo (cartões, dados de clientes, contratos) trafegam protegidos por RSA/ECC. Quem gravar esse tráfego agora poderá decifrá-lo quando existir um computador quântico relevante — por isso a troca de chaves é a prioridade número um.
- **Assinaturas e certificados** são menos urgentes (não têm efeito retroativo), **exceto raízes de confiança de longa validade**, que precisam ser planejadas com anos de antecedência.
- Parte dos achados **não é quântica**: TLS 1.0, SHA-1 e chaves RSA-1024 são problemas **de hoje** e foram tratados primeiro.

## Principais riscos encontrados (baseline)

| # | Risco | Ativo | Nível |
|---|---|---|---|
| 1 | Troca de chaves 100% clássica (sem ML-KEM híbrido) | `api-gateway` | 🔴 Crítico |
| 2 | Transporte de chave RSA aceito (sem forward secrecy) | `corp-web` | 🔴 Crítico |
| 3 | Troca de chaves 100% clássica (sem ML-KEM híbrido) | `corp-web` | 🔴 Crítico |
| 4 | Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção | `payments-api-code` | 🔴 Crítico |
| 5 | Raiz/AC quantum-vulnerável de longa validade (RSA-2048, até 2046) | `internal-pki` | 🔴 Crítico |

## O que já foi feito

1. Inventário completo e CBOM (lista máquina-legível de toda a criptografia).
2. TLS 1.3 com troca de chaves **híbrida ML-KEM** nos serviços críticos (internet banking e APIs de pagamento).
3. SSH administrativo com troca de chaves híbrida pós-quântica.
4. Raiz de certificação de transição (ECDSA P-384, validade curta) e **prova de conceito de raiz pós-quântica (ML-DSA)**.
5. Sistema de terceiro sem suporte (portal de parceiros) **endurecido e formalmente excetuado**, com plano de saída.

## Riscos que permanecem e decisões pedidas

| ID | Nível | Score | Ativo | Achado | Cat. |
|---|---|---|---|---|---|
| F-001 | 🔴 Crítico | 25 | `payments-api-code` | Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção | HNDL |
| F-002 | 🟠 Alto | 15 | `legacy-portal` | Troca de chaves 100% clássica (sem ML-KEM híbrido) | HNDL |
| F-003 | 🟠 Alto | 15 | `payments-api-code` | Cliente TLS de saída aceita versão legada | CLASSICO |
| F-004 | 🟠 Alto | 15 | `payments-api-code` | 2 chave(s) privada(s) junto ao código da aplicação | CLASSICO |
| F-005 | 🟠 Alto | 15 | `payments-api-code` | Raiz de confiança embutida na aplicação (bloqueia rotação de PKI) | AGIL |
| F-006 | 🟠 Alto | 12 | `legacy-portal` | TLS 1.3 não suportado (pré-requisito para PQ híbrido) | AGIL |

**Decisões necessárias da liderança:**

- Aprovar o **projeto de migração da criptografia da aplicação de pagamentos** (cofre de cartões e tokens), hoje o maior risco residual de confidencialidade.
- Exigir **roadmap pós-quântico contratual** do fornecedor do portal de parceiros — ou orçar a substituição.
- Incluir requisitos PQC (TLS 1.3 + ML-KEM híbrido, agilidade criptográfica) em **todas as novas aquisições**.

## Roadmap recomendado

| Horizonte | Ações |
|---|---|
| **0–3 meses** | Manter o inventário/CBOM vivo no pipeline · eliminar chaves privadas do repositório · corrigir MD5/SHA-1 e TLS mínimo da aplicação |
| **3–12 meses** | Migrar key-wrapping do cofre de cartões para ML-KEM (híbrido) · centralizar criptografia num serviço com algoritmo configurável · OpenSSH ≥ 9.9 (ML-KEM) |
| **12–36 meses** | PKI pós-quântica (ML-DSA) para uso interno · substituir o portal legado · data de corte do fallback clássico no TLS |

_Relatório técnico completo: [`relatorio-tecnico.md`](relatorio-tecnico.md)._

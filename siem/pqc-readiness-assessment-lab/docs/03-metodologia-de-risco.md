# 03 — Metodologia de risco

## Princípio: prontidão, não comprometimento

Encontrar RSA, ECDSA ou ECDHE **não é** encontrar uma vulnerabilidade explorável hoje. Algoritmos de chave
pública clássicos são quebrados pelo algoritmo de Shor **em um computador quântico criptograficamente relevante
(CRQC)** — que ainda não existe. O que existe hoje é:

1. **Coleta antecipada** (*harvest now, decrypt later*): tráfego e dados cifrados podem ser copiados agora e
   decifrados depois. Isso afeta **confidencialidade** e é o motivo de a troca de chaves ser prioridade.
2. **Prazo de migração longo**: trocar criptografia em produtos, PKI e código leva anos.
3. **Problemas clássicos reais** (TLS 1.0, SHA-1, RSA-1024) que nada têm a ver com quântica.

Por isso o modelo **separa categorias** e nunca soma "RSA-2048 saudável" com "TLS 1.0 habilitado" como se fossem
o mesmo tipo de problema.

## Categorias

| Código | Categoria | Quando se aplica | Efeito retroativo? |
|---|---|---|---|
| `CLASSICO` | Risco clássico atual | protocolo/cifra/hash/chave fracos **hoje** | — |
| `HNDL` | Exposição quântica de confidencialidade | troca de chaves ou *key-wrapping* RSA/ECC/DH protegendo dados de longa vida | **sim** |
| `AUTH` | Exposição quântica de autenticação | assinaturas/certificados RSA/ECDSA | não (exceto raízes longas) |
| `AGIL` | Agilidade / dívida de migração | pré-requisitos ausentes (sem TLS 1.3, algoritmo fixo no código, raiz embutida) | — |
| `OK` | Mitigado | controle PQ verificado na varredura | — |

## Pontuação

`Risco = Probabilidade (1–5) × Impacto (1–5)` → Crítico ≥ 20 · Alto ≥ 12 · Médio ≥ 6 · Baixo ≥ 1.

**Impacto** = criticidade do ativo no registro (`assets.yml`), ajustada por regra (ex.: assinatura de leaf usa
criticidade − 1; raiz de confiança usa 5).

**Probabilidade** depende da categoria:

### HNDL — desigualdade de Mosca

> Se **X + Y > Z**, o dado ficará exposto antes de a migração terminar.
> X = por quanto tempo o dado precisa permanecer sigiloso · Y = tempo para migrar · Z = horizonte até um CRQC.

| Condição | Probabilidade |
|---|---|
| X + Y ≥ Z | 5 |
| X + Y ≥ 0,75·Z | 4 |
| X + Y ≥ 0,5·Z | 3 |
| abaixo disso | 2 |

Ajustes: −1 para serviço de rede **não** exposto à internet (coleta exige acesso prévio); +1 quando há transporte
de chave RSA (sem forward secrecy — um único segredo abre todas as sessões gravadas).

**Z é uma premissa, não uma previsão.** O padrão do lab é 10 anos; `pqcscan assess --crqc-horizon N` refaz a
priorização e o teste `test_sensitivity_to_crqc_horizon` garante que horizontes menores aumentam o risco.

### AUTH

Assinaturas não têm efeito retroativo: um certificado RSA expirado não pode ser "forjado no passado". A exceção
são **raízes de confiança de longa validade** — elas continuarão sendo aceitas quando um CRQC existir:

| Raiz válida por… | Probabilidade |
|---|---|
| ≥ Z anos | 4 |
| ≥ Z/2 anos | 3 |
| menos | 2 |

Leafs: 2 se validade > 398 dias, senão 1.

### CLASSICO e AGIL

Probabilidade fixa por regra (2–4), com +1 para exposição à internet quando aplicável.

## Catálogo de regras

| Regra | Categoria | Achado |
|---|---|---|
| T01 | CLASSICO | TLS 1.0/1.1 habilitado |
| T02 | CLASSICO | Cifras 3DES/RC4/CBC-SHA1 aceitas (via Nmap) |
| T03 | HNDL | Transporte de chave RSA aceito (sem forward secrecy) |
| T04 | HNDL | Troca de chaves 100% clássica (nenhum grupo ML-KEM híbrido) |
| T05 | AGIL | TLS 1.3 indisponível (pré-requisito do híbrido) |
| T06 | OK | Grupo híbrido PQ negociado por padrão |
| T07 | AGIL | Fallback clássico aceito (perfil de transição) |
| T08 | AGIL | PQ aceito mas não preferido |
| C01 / C02 / C05 / C08 | CLASSICO | RSA < 2048 · assinatura SHA-1/MD5 · leaf autoassinado · expirado |
| C03 | AUTH | Leaf com chave/assinatura RSA/ECDSA |
| C04 | AUTH | Raiz/AC quantum-vulnerável de longa validade |
| C06 | AGIL | Abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072) |
| C07 | OK | Certificado ML-DSA |
| S01 / S03 | CLASSICO | KEX SHA-1 · ssh-rsa / CBC / hmac-sha1 |
| S02 | HNDL | Sem KEX híbrido (sntrup761x25519 / mlkem768x25519) |
| S04 / S05 | OK / AGIL | KEX híbrido preferido / oferecido mas não preferido |
| S06 | AUTH | Host keys clássicas |
| K01 | HNDL | RSA-OAEP / ECDH protegendo dados no código |
| K02 | AUTH | Assinaturas RSA/ECDSA (JWT, webhooks) |
| K03 / K05 / K07 | CLASSICO | MD5/SHA-1 · TLS mínimo legado em cliente · chave privada junto ao código |
| K04 / K06 / K08 | AGIL | AES-128 (Grover) · algoritmos espalhados · raiz embutida na aplicação |

## Prontidão PQ por serviço de rede

| Nível | Rótulo | Critério |
|---|---|---|
| 0 | Vulnerável hoje | existe achado `CLASSICO` Alto/Crítico |
| 1 | Clássico robusto | sem problema clássico grave, sem PQ |
| 2 | PQ híbrido na troca de chaves | T06 ou S04 verificado |
| 3 | PQ completo | troca de chaves híbrida **e** autenticação ML-DSA |

## Corroboração

Cada achado de troca de chaves cita, quando disponível, duas fontes independentes além da sonda ativa: a
**captura passiva** (tshark: o cliente ofereceu `X25519MLKEM768` e o servidor respondeu com…) e o
**testssl.sh** (`FS_KEMs`). Severidades do testssl.sh **sem texto de achado** são tratadas como falha da sonda
(artefato), nunca como achado.

## Mapeamento para frameworks

Cada achado aponta uma das seis ações imediatas do aviso da NSA de dezembro de 2026 e um horizonte
(Imediato 0–3 m · Curto 3–12 m · Médio 12–36 m). Ver [`08-referencias.md`](08-referencias.md).

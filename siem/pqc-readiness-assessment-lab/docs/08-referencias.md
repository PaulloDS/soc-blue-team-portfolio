# 08 — Referências e mapeamento

## Documentos oficiais

| Fonte | Documento | Uso neste projeto |
|---|---|---|
| NSA (2 dez. 2026) | [NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) | contexto e urgência |
| NSA (CSA, dez. 2026) | [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) | as **6 ações** usadas para mapear cada achado |
| NIST | [Post-Quantum Cryptography (projeto)](https://csrc.nist.gov/projects/post-quantum-cryptography) | FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), publicados em 13/08/2024; HQC selecionado em 11/03/2025 |
| NIST (out. 2026) | [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards](https://nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography) | cronograma de transição para algoritmos vulneráveis |
| CISA / NSA / NIST | [Quantum-Readiness: Migration to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3498776/post-quantum-cryptography-cisa-nist-and-nsa-recommend-how-to-prepare-now/) | roadmap de prontidão, inventário, engajamento de fornecedores |
| Casa Branca / OMB (jun. 2026) | [M-26-15 — Execution of the Migration to Post-Quantum Cryptography](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) | contexto regulatório (EO 14412) |
| CycloneDX | [CycloneDX 1.6 — CBOM](https://cyclonedx.org/capabilities/cbom/) | formato do inventário máquina-legível |

## As seis ações imediatas da NSA → este lab

| # | Ação (resumo) | Onde aparece aqui |
|---|---|---|
| 1 | Inventariar o uso de criptografia (TLS, SSH, certificados, código…), com dono e versão | Discovery + `assets.yml` + CBOM |
| 2 | Migrar serviços TLS para TLS 1.3 com PQ habilitado; configurar perfil aprovado, sem defaults não-PQ | corp-web / api-gateway |
| 3 | Estruturar ACs e raízes de confiança pós-quânticas (interino: P-384 / RSA ≥ 3072) | raiz G2 P-384 + raiz ML-DSA-65 |
| 4 | Substituir certificados e reassinar software/firmware | leafs P-384 de 200 dias, ML-DSA na PoC |
| 5 | Atualizar produtos para habilitar PQ; cobrar fornecedores; testar antes de produção | nginx/OpenSSL 3.5, OpenSSH |
| 6 | Triar sistemas que não podem migrar: plano, isolamento, detecção de cripto fraca no tráfego | legacy-portal + captura passiva |

> O aviso da NSA é dirigido a sistemas de segurança nacional (NSS) e à base industrial de defesa dos EUA; os
> prazos CNSA 2.0 **não** se aplicam a uma fintech brasileira. Aqui ele é usado como **referência de boas
> práticas**, que é como o próprio material sugere que pode ser compartilhado.

## Algoritmos

| Uso | Clássico (vulnerável a Shor) | Pós-quântico (NIST) | Híbrido usado no lab |
|---|---|---|---|
| Troca de chaves / KEM | RSA key transport, (EC)DHE | ML-KEM-512/768/1024 (FIPS 203) | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `sntrup761x25519`, `mlkem768x25519` (SSH) |
| Assinatura | RSA, ECDSA, Ed25519 | ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | — (PoC ML-DSA-65 puro) |
| Simétrico | AES-128 (margem reduzida por Grover) | AES-256 | — |

## Ferramentas

[OpenSSL 3.5](https://github.com/openssl/openssl) · [Nmap](https://nmap.org) ·
[testssl.sh](https://github.com/testssl/testssl.sh) · [Wireshark/tshark](https://www.wireshark.org) ·
[nginx](https://github.com/nginx/nginx) · [OpenSSH](https://www.openssh.com) · Python (`cryptography`, `PyYAML`,
`matplotlib`) · Docker.

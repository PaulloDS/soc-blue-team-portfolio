# 04 — Etapa 1: Discovery

**Objetivo:** responder, com evidência, *onde* há criptografia de chave pública, *qual* e *protegendo o quê*.
Orquestração: [`scripts/run_discovery.sh`](../scripts/run_discovery.sh).

## Fontes e o que cada uma enxerga

| Ferramenta | Tipo | O que entrega no inventário | Limite |
|---|---|---|---|
| `openssl s_client` 3.5 (via `pqcscan`) | ativa | protocolos aceitos, cipher/grupo padrão, RSA estático aceito, **grupos ML-KEM** sondados um a um, cadeia de certificados | só testa o que o binário cliente suporta |
| Leitura do `SSH_MSG_KEXINIT` (`pqcscan`) | ativa | KEX, host keys, cifras e MACs **na ordem de preferência** do servidor, sem autenticar | — |
| Nmap NSE | ativa | `ssl-enum-ciphers` (suites + nota), `ssl-cert`, `ssh2-enum-algos`, `ssh-hostkey`, versão do serviço | não negocia ML-KEM (ver "pontos cegos") |
| testssl.sh | ativa | protocolos, forward secrecy, **`FS_KEMs`**, certificado, vulnerabilidades conhecidas | sondas podem falhar em perfis só-PQ |
| Wireshark / tshark | **passiva** | o que foi **realmente negociado** na rede: grupos oferecidos no ClientHello e escolhidos no ServerHello | só vê o tráfego que passou |
| Scanner de código (`pqcscan`) | estática | uso de RSA/ECC/hash/AES por arquivo e linha, com o **uso** (cifragem × assinatura) | regex: não substitui SAST |
| Scanner de arquivos PEM | estática | certificados e chaves soltos (tipo, tamanho, validade, se é AC) | — |

## Comandos-chave (reproduzíveis à mão)

```bash
# Protocolos legados e RSA estático
openssl35 s_client -connect 127.0.0.1:8443 -tls1 -cipher 'ALL:@SECLEVEL=0' </dev/null | grep -E 'Protocol|Cipher is'
openssl35 s_client -connect 127.0.0.1:9443 -tls1_2 -cipher 'kRSA:@SECLEVEL=0' </dev/null | grep 'Cipher is'

# Grupo híbrido pós-quântico aceito?
openssl35 s_client -connect 127.0.0.1:10443 -tls1_3 -groups X25519MLKEM768 </dev/null | grep -E 'group|Cipher is'

# KEX SSH
nmap -Pn -p2222 --script ssh2-enum-algos 127.0.0.1

# Inventário passivo: grupos oferecidos/escolhidos em cada handshake
tshark -r results/baseline/raw/handshakes.pcapng -Y 'tls.handshake.type in {1 2}' \
  -T fields -e tcp.dstport -e tls.handshake.type -e tls.handshake.extensions_key_share_group
```

Códigos de grupo TLS relevantes (IANA): `29` X25519 · `23` secp256r1 · `24` secp384r1 ·
`4588` **X25519MLKEM768** · `4587` SecP256r1MLKEM768 · `4589` SecP384r1MLKEM1024.

## O que o baseline revelou

Resultado completo: [`reports/inventario-baseline.md`](../reports/inventario-baseline.md).

- **legacy-portal**: aceita TLS 1.0/1.1; cipher padrão `AES128-SHA` — transporte de chave **RSA** (sem forward
  secrecy); certificado **RSA-1024 autoassinado com SHA-1**. Nmap: nota mínima **F**.
- **corp-web**: só TLS 1.2, ECDHE P-256 preferido, **mas `AES256-GCM-SHA384` (RSA estático) ainda é aceito**.
  O Nmap dá nota **A** a esse serviço — um bom lembrete de que **nota clássica ≠ prontidão PQ**.
- **api-gateway**: TLS 1.2/1.3 com X25519 e ECDSA P-256 — impecável pelo padrão clássico, **0% PQ**. Na captura,
  o cliente com ML-KEM ofereceu `X25519MLKEM768` e o servidor escolheu `x25519`.
- **vpn-ssh**: `diffie-hellman-group14-sha1` e `group-exchange-sha1` **no topo** da lista, host key `ssh-rsa`,
  cifras CBC, `hmac-sha1`, nenhum KEX híbrido.
- **payments-api**: 14 ocorrências de criptografia em 6 arquivos — incluindo **RSA-OAEP embrulhando a chave AES
  do cofre de cartões** (dado com retenção de 10 anos), ECDH estático com parceiro, JWT RS256, MD5/SHA-1,
  duas chaves privadas junto ao código e a raiz corporativa embutida.
- **PKI**: raiz RSA-2048 válida até **2046**.

## A evidência passiva em números

Cada porta recebeu dois clientes: OpenSSL 3.5 (com ML-KEM) e OpenSSL 3.0 (sem). O ClientHello do cliente PQ
tem **1.515 bytes** contra **294 bytes** do clássico — a chave pública ML-KEM-768 sozinha ocupa ~1,2 KB.
Esse aumento é relevante para middleboxes, WAFs e IDS que assumem ClientHello em um único pacote: vale testar
a cadeia de rede antes de ativar PQ em produção.

## Pontos cegos das ferramentas clássicas (lição do cenário remediado)

Depois da remediação, o Nmap `ssl-enum-ciphers` **não retornou nada** para os serviços só-TLS 1.3/só-PQ e
identificou um deles como `cirrossp`; o testssl.sh emitiu severidades **sem texto** em `FS_TLS13_sig_algs`.
Sem um cliente com ML-KEM, um auditor concluiria que esses serviços estão "com erro", não "mais seguros". O
`pqcscan` registra essas divergências na seção 5.1.1 do relatório técnico em vez de transformá-las em achados.

## Entregáveis desta etapa

- Inventário de certificados e algoritmos — `reports/inventario-*.md`
- CBOM CycloneDX 1.6 — `reports/cbom-*.json`
- Evidências brutas — `results/<cenário>/raw/`

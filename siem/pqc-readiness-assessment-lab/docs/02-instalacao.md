# 02 — Instalação e execução

## Opção A — Docker (recomendada)

Requisitos: Docker + Compose v2.

> As evidências versionadas em `results/` foram coletadas no **modo nativo** (Opção B), com as mesmas
> configurações. O caminho Docker usa os mesmos arquivos de `lab/services/`; se algo divergir na sua máquina
> (versões de imagem), abra uma issue.

```bash
git clone https://github.com/PaulloDS/soc-blue-team-portfolio.git
cd soc-blue-team-portfolio/siem/pqc-readiness-assessment-lab
AUD="docker compose -f lab/docker-compose.yml --profile audit run --rm auditor"

# 0. Estação de auditoria (Alpine 3.22: OpenSSL 3.5 + Nmap + testssl.sh + tshark + Python)
docker compose -f lab/docker-compose.yml --profile audit build auditor
$AUD lab/pki/gen_pki.sh                                     # PKI do lab (inclui ML-DSA)

# 1. Baseline
(cd lab && LAB_MODE=baseline docker compose up -d --build)
$AUD ./scripts/run_discovery.sh baseline

# 2. Remediação + nova varredura + relatórios
(cd lab && LAB_MODE=remediated docker compose --profile pq up -d --force-recreate)
$AUD bash -c "./scripts/run_discovery.sh remediated && python3 -m pqcscan report"
```

> Com as ferramentas instaladas no host (Opção B), o atalho é `./scripts/run_all.sh docker`.

## Opção B — Nativo (VM Linux, sem Docker)

```bash
sudo apt install -y nmap tshark openssh-server bsdextrautils git build-essential libpcre2-dev zlib1g-dev
git clone --depth 1 https://github.com/testssl/testssl.sh.git ~/testssl

# OpenSSL 3.5 em /opt/openssl35 (não substitui o do sistema)
git clone --depth 1 --branch openssl-3.5.4 https://github.com/openssl/openssl.git
cd openssl && ./Configure --prefix=/opt/openssl35 --libdir=lib && make -j"$(nproc)" && sudo make install_sw && cd ..
sudo mkdir -p /opt/openssl35/ssl && sudo cp openssl/apps/openssl.cnf /opt/openssl35/ssl/
printf '#!/bin/sh\nLD_LIBRARY_PATH=/opt/openssl35/lib exec /opt/openssl35/bin/openssl "$@"\n' \
  | sudo tee /usr/local/bin/openssl35 && sudo chmod +x /usr/local/bin/openssl35

# nginx linkado ao OpenSSL 3.5 (para grupos híbridos no servidor)
git clone --depth 1 --branch release-1.28.0 https://github.com/nginx/nginx.git
cd nginx && ./auto/configure --prefix=/opt/nginx-pq --with-http_ssl_module \
  --with-cc-opt=-I/opt/openssl35/include \
  --with-ld-opt="-L/opt/openssl35/lib -Wl,-rpath,/opt/openssl35/lib" && make -j"$(nproc)" && sudo make install && cd ..

# Rodar tudo (a partir de soc-blue-team-portfolio/siem/pqc-readiness-assessment-lab)
export OPENSSL_BIN=openssl35 LEGACY_OPENSSL=/usr/bin/openssl \
       TESTSSL=~/testssl/testssl.sh TESTSSL_OPENSSL=/opt/openssl35/bin/openssl \
       NGINX_BIN=/opt/nginx-pq/sbin/nginx
sudo -E ./scripts/run_all.sh native
```

## Etapas individuais

```bash
./scripts/run_discovery.sh baseline          # Etapa 1: nmap + testssl + tshark + pqcscan
python3 -m pqcscan assess --scenario baseline --crqc-horizon 15   # sensibilidade a Z
./scripts/apply_remediation.sh native        # Etapa 3: troca configs, revarre, valida
python3 -m pqcscan report                    # regenera relatórios a partir de results/
pytest -q                                    # testes offline (não precisam do lab no ar)
```

## Saídas

| Caminho | Conteúdo |
|---|---|
| `results/<cenário>/raw/` | evidências brutas: `nmap.xml/.txt`, `testssl-<porta>.json/.txt`, `handshakes.pcapng` |
| `results/<cenário>/inventory.json` | inventário consolidado (sondas + ferramentas externas) |
| `results/<cenário>/assessment.json` | achados classificados e pontuados |
| `results/validation.json` | comparação baseline × remediado |
| `reports/` | relatórios executivo e técnico, inventários, matriz, CBOMs, CSVs, gráficos |

## Segurança

- Rode **somente** contra o próprio laboratório (`127.0.0.1` / rede isolada).
- A PKI e as chaves são geradas localmente e **não são versionadas** (`.gitignore`). Nunca reutilize-as.
- A captura com `tshark` exige privilégio; restrinja à interface de loopback / rede do lab.

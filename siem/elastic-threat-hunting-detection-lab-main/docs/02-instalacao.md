# 02 — Instalação passo a passo

> Tempo estimado: 45–90 min. Pré-requisito mental: tudo roda em **VMs de laboratório isoladas**. Snapshot antes de cada etapa sensível.

## A. Host ELK (Docker)

1. **Pré-requisitos:** Docker + Docker Compose, 4 GB de RAM livres, e no Linux:
   ```bash
   sudo sysctl -w vm.max_map_count=262144   # exigido pelo Elasticsearch
   # persistir: echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf
   ```
2. **Configurar variáveis:**
   ```bash
   cd infra/elastic
   cp .env.example .env
   # edite .env: defina senhas fortes e gere a chave de criptografia do Kibana:
   openssl rand -hex 32    # cole em KIBANA_ENCRYPTION_KEY
   ```
3. **Subir a stack:**
   ```bash
   docker compose up -d
   docker compose ps          # aguarde es01 e kibana "healthy"
   ```
4. **Acessar o Kibana:** `http://<IP_DO_ELK>:5601` — usuário `elastic`, senha do `.env`.

## B. VM Vítima (Windows)

1. Baixe das fontes **oficiais** (e anote os caminhos):
   - **Sysmon** (Sysinternals / Microsoft).
   - **Winlogbeat** `.zip`, **mesma versão** do `STACK_VERSION` do `.env`.
2. Copie a pasta `infra/windows/` para a VM.
3. Em um PowerShell **como Administrador**:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\Setup-Victim.ps1 -ElkHost 192.168.56.10 -ElasticPassword 'SENHA_DO_ENV' `
       -SysmonPath C:\Tools\Sysmon64.exe `
       -WinlogbeatZip C:\Tools\winlogbeat-8.17.0-windows-x86_64.zip
   ```
   O script configura auditoria, PowerShell logging, instala Sysmon + Winlogbeat e inicia o serviço.
4. **Validar ingestão:** no Kibana → **Discover** → data view `winlogbeat-*`. Faça um `whoami` na VM e confirme que aparece o `process.name: cmd.exe/whoami.exe`.

## C. VM Atacante + Atomic Red Team

1. **Atomic Red Team (motor de emulação):** na VM vítima (ou numa VM dedicada), em PowerShell admin, siga a instalação oficial do projeto **invoke-atomicredteam** (Red Canary) — repositório público em `github.com/redcanaryco/invoke-atomicredteam`. Importe o módulo na sessão:
   ```powershell
   Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
   ```
2. **Servidor para Ingress Tool Transfer** (na VM atacante), para a técnica T1105:
   ```bash
   echo "ETHLAB benign marker" > ethlab-payload.txt
   python3 -m http.server 8000
   ```

## D. Carregar as regras de detecção

Do host onde está o repositório (com acesso ao Kibana):
```bash
python3 tools/gen_elastic_rules.py
python3 tools/build_ndjson.py
export KIBANA_URL=http://192.168.56.10:5601 ELASTIC_USER=elastic ELASTIC_PASSWORD='SENHA'
./tools/deploy_rules.sh
```
Depois, em **Security > Rules**, habilite as regras importadas (prefixo `ETH-Lab`).

## Próximo passo
Siga para `03-threat-hunting.md` (hunting) e `04-simulacoes.md` (emulação).

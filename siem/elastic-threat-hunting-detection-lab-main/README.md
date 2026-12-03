# 🛡️ Elastic Threat Hunting & Detection Engineering Lab

![Stack](https://img.shields.io/badge/Elastic_Stack-8.17-005571?logo=elastic&logoColor=white)
![Sysmon](https://img.shields.io/badge/Sysmon-13%2B-0078D6?logo=windows&logoColor=white)
![ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-mapped-red)
![Tests](https://img.shields.io/badge/pytest-39_passed-success)
![License](https://img.shields.io/badge/license-MIT-green)

Ambiente completo de **Blue Team** para monitoramento e investigação de ameaças com **Elastic Stack + Windows Event Logs + Sysmon**, demonstrando duas competências complementares:

- 🔎 **Threat Hunting** — investigação proativa de comportamento suspeito, guiada por hipótese, sem depender de alertas pré-existentes.
- ⚙️ **Detection Engineering** — transformação dos achados do hunting em regras de detecção reutilizáveis, versionadas e testadas.

O diferencial do projeto é o **loop fechado e mensurável**: emular ataque (Atomic Red Team) → caçar na telemetria → escrever a regra → **medir** cobertura e tempo de detecção (MTTD).

---

## 🧭 Como funciona

```
Emulação (Atomic Red Team)  ──▶  Telemetria (Sysmon + Audit + PowerShell)
         │                                   │
         │ ground-truth.csv                  ▼
         │                          Elastic Stack (Kibana)
         │                        ┌──────────┴───────────┐
         │                        ▼                      ▼
         │                 Threat Hunting          Detection Engine
         │                  (Discover)              (regras + alertas)
         │                        │                      │
         └────────────▶  tools/measure_coverage.py  ◀────┘
                          (% cobertura, MTTD, gaps)
```

## 📂 Estrutura

```
elastic-threat-hunting-detection-lab/
├── infra/
│   ├── elastic/            # docker-compose (ES + Kibana) + .env.example
│   └── windows/            # Sysmon, Winlogbeat, Setup-Victim.ps1 (auditoria/logging)
├── simulations/            # orquestrador de emulação (Atomic Red Team) + planos
├── hunts/                  # playbooks de threat hunting (hipótese → query → triagem)
├── detections/
│   ├── sigma/              # regras Sigma portáveis (YAML)
│   └── elastic/            # regras do Detection Engine (JSON) + NDJSON importável
├── tools/                  # geração de regras, deploy, medição de cobertura, navigator
├── tests/                  # pytest: valida schema, IDs únicos, mapeamento ATT&CK
├── docs/                   # 01→07: arquitetura, instalação, hunting, DE, medição, catálogo
└── .github/workflows/      # CI (pytest em cada push)
```

## 🚀 Início rápido

```bash
# 1. Subir a stack
cd infra/elastic && cp .env.example .env    # edite senhas + openssl rand -hex 32
docker compose up -d

# 2. (na VM Windows) preparar a vítima
#    .\Setup-Victim.ps1 -ElkHost <IP> -ElasticPassword <senha> -SysmonPath ... -WinlogbeatZip ...

# 3. Gerar + validar + importar regras
python3 tools/gen_elastic_rules.py && python3 tools/build_ndjson.py
pytest -q
export KIBANA_URL=http://<IP>:5601 ELASTIC_USER=elastic ELASTIC_PASSWORD='senha'
./tools/deploy_rules.sh

# 4. Emular (Atomic Red Team) e medir
#    .\simulations\Run-Emulation.ps1 -Plan .\simulations\plan-full-chain.txt
python3 tools/measure_coverage.py
```

Guia detalhado em [`docs/02-instalacao.md`](docs/02-instalacao.md).

## 🖼️ Demonstração (dados de exemplo)

> ⚠️ As imagens abaixo são **renderizações do lab sobre dados sintéticos de exemplo**, para
> ilustrar o fluxo — **não** são capturas de uma instância Kibana ao vivo. Rodando a stack na
> sua VM (ver instalação), substitua os PNGs em `assets/screenshots/` pelos seus prints reais.
> O passo a passo e a reprodução estão em [`demo/README.md`](demo/README.md).

**Threat Hunting — Discover (amostra de eventos + stacking por técnica)**

![Hunting](assets/screenshots/01-hunting-discover.png)

**Detection Engine — alertas gerados (amostra), por técnica ATT&CK**

![Detections](assets/screenshots/02-detection-engine-alertas.png)

Na demonstração com dados de exemplo, as **8 regras casaram** com a telemetria esperada
([`demo/coverage-demo.md`](demo/coverage-demo.md)). O MTTD real é medido só na execução ao vivo.

## 🎯 Cobertura MITRE ATT&CK

| Tática | Técnica | Hunt | Regra |
|---|---|---|---|
| Execution | T1059.001 PowerShell | HUNT-0001 | `eth-t1059-001-powershell-encoded` |
| Command & Control | T1105 Ingress Tool Transfer | HUNT-0003 | `eth-t1105-certutil-download` |
| Persistence | T1547.001 Run Keys | HUNT-0002 | `eth-t1547-001-run-key` |
| Persistence | T1053.005 Scheduled Task | HUNT-0002 | `eth-t1053-005-schtasks` |
| Persistence | T1136.001 Create Account | HUNT-0002 | `eth-t1136-001-local-admin-created` (EQL) |
| Credential Access | T1003.001 LSASS Memory | HUNT-0003 | `eth-t1003-001-lsass-access` |
| Defense Evasion | T1562.001 Impair Defenses | — | `eth-t1562-001-defender-exclusion` |
| Defense Evasion | T1070.001 Clear Event Logs | — | `eth-t1070-001-clear-eventlog` |
| Discovery | T1087/T1082/T1057… | HUNT (stacking) | alvo de hunting |

Catálogo completo gerado automaticamente: [`docs/07-catalogo-deteccoes.md`](docs/07-catalogo-deteccoes.md).
Layer para o ATT&CK Navigator: `reports/attack-navigator-layer.json`.

## 🧪 Testes

```bash
pytest -q      # 39 testes: schema Sigma/Elastic, UUIDs, rule_id únicos, NDJSON, mapeamento ATT&CK
```

## ⚠️ Uso ético e segurança

Este laboratório é **estritamente educacional** e deve rodar em **VMs isoladas** (rede host-only/internal, sem rota para a internet ou para redes reais). A emulação de adversário é executada pelo [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam) (Red Canary), ferramenta pública mantida pela comunidade de segurança. **Tire snapshot antes de cada rodada** e use a rotina de `-Cleanup`. Use apenas em ambientes que você possui e está autorizado a testar.

## 📜 Licença

MIT — ver [`LICENSE`](LICENSE).

---
*Autor: Paulo Douglas · foco em segurança ofensiva e defensiva · documentação de aprendizado em público.*

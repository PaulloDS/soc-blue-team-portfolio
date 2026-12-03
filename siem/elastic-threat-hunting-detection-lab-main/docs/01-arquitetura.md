# 01 — Arquitetura do laboratório

## Visão geral

```
┌──────────────────────────┐        telemetria (ECS)        ┌───────────────────────────┐
│   VM Vítima (Windows)     │  ───────────────────────────▶ │   Host ELK (Docker)       │
│                           │                                │                           │
│  • Sysmon (EID 1,3,10,11, │        Winlogbeat              │  • Elasticsearch (9200)   │
│    13,22)                 │   (módulos security/sysmon/    │  • Kibana (5601)          │
│  • Advanced Audit Policy  │    powershell → ECS)           │     - Discover (hunting)  │
│    (4624/4625/4688/4720/  │                                │     - Detection Engine    │
│     4732/4698/1102 ...)   │                                │       (regras + alertas)  │
│  • PowerShell Script Block│                                │                           │
│    Logging (4104)         │                                │                           │
└──────────────────────────┘                                └───────────────────────────┘
          ▲
          │ técnicas ATT&CK (Atomic Red Team)
┌──────────────────────────┐
│   VM Atacante (Kali/Linux)│   • servidor HTTP p/ Ingress Tool Transfer
│   ou execução local       │   • origem de conexões C2 simuladas
└──────────────────────────┘
```

## Componentes

| Componente | Papel | Onde configurar |
|---|---|---|
| **Elasticsearch** | Armazena e indexa a telemetria | `infra/elastic/docker-compose.yml` |
| **Kibana** | Hunting (Discover) + Detection Engine (regras/alertas) | idem |
| **Winlogbeat** | Coleta e normaliza eventos do Windows para ECS | `infra/windows/winlogbeat.yml` |
| **Sysmon** | Telemetria profunda de processo/rede/registro/LSASS | `infra/windows/sysmon-config.xml` |
| **Advanced Audit Policy** | Eventos nativos de segurança do Windows | `infra/windows/Setup-Victim.ps1` |
| **Atomic Red Team** | Motor de emulação de adversário (externo) | `simulations/Run-Emulation.ps1` |

## Rede sugerida (rede interna isolada do host)

| Host | IP sugerido | SO |
|---|---|---|
| ELK | 192.168.56.10 | Linux (Docker) |
| Vítima | 192.168.56.11 | Windows 10/11 ou Server |
| Atacante | 192.168.56.20 | Kali Linux |

> **Isolamento:** use rede *host-only* / *internal*. A VM vítima vai ter o Defender parcialmente relaxado e executar técnicas ofensivas — ela nunca deve ter rota para a internet ou para a sua rede real. Tire snapshot antes de cada rodada.

## Fluxo de dados ECS

Os módulos do Winlogbeat convertem os eventos para o Elastic Common Schema. Campos que você mais usa:

| Conceito | Campo ECS | Também disponível (raw) |
|---|---|---|
| Nome do processo | `process.name` | `winlog.event_data.Image` |
| Linha de comando | `process.command_line` | `winlog.event_data.CommandLine` |
| Processo pai | `process.parent.name` | `winlog.event_data.ParentImage` |
| Código do evento | `event.code` | `winlog.event_id` |
| Caminho de registro | `registry.path` | `winlog.event_data.TargetObject` |
| Script decodificado | `powershell.file.script_block_text` | — |
| Host | `host.name` / `winlog.computer_name` | — |

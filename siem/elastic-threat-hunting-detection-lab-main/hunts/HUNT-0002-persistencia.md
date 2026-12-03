# HUNT-0002 — Mecanismos de persistência recém-criados

| Campo | Valor |
|---|---|
| **ID** | HUNT-0002 |
| **Hipótese** | Um atacante estabeleceu persistência via Run keys, tarefas agendadas, pasta Startup ou novos serviços. |
| **ATT&CK** | T1547.001, T1053.005, T1543.003, T1136.001 |
| **Fonte de dados** | Sysmon EID 1/11/13, Security EID 4698/4697/4720/4732 |
| **Data views** | `winlogbeat-*` |
| **Autor** | Paulo Douglas |

## Racional
Persistência é um dos melhores pontos de hunting: é relativamente rara, de alto valor e deixa artefato durável. A estratégia é **stacking** (contagem por frequência) — o raro tende a ser o malicioso.

## Passo 1 — Run keys (Sysmon EID 13)
```kql
event.category: "registry" and
registry.path: (*\\CurrentVersion\\Run\\* or *\\CurrentVersion\\RunOnce\\*)
```
Em **Discover**, visualize por `registry.data.strings` (o que será executado). Stacking: valores que aparecem em 1 único host são suspeitos; caminhos em `\AppData\`, `\Temp\`, `\Public\` sobem a prioridade.

## Passo 2 — Tarefas agendadas (Security EID 4698 + Sysmon EID 1)
```kql
event.code: "4698" or (process.name: "schtasks.exe" and process.command_line: *create*)
```
Avalie `Task Name`, a ação (`Command`) e a conta (`/ru SYSTEM` é bandeira). Tarefas apontando para binários fora de `C:\Program Files\` merecem olhar.

## Passo 3 — Novos serviços (Security EID 4697 / Sysmon EID 1 com sc.exe)
```kql
event.code: "4697" or (process.name: "sc.exe" and process.command_line: *create*)
```

## Passo 4 — Pasta Startup (Sysmon EID 11)
```kql
event.code: "11" and file.path: *\\Start?Menu\\Programs\\Startup\\*
```

## Passo 5 — Novas contas e mudança de grupo privilegiado
```kql
event.code: ("4720" or "4732" or "4728")
```
Correlacione 4720 (conta criada) + 4732 (adicionada a Administradores) na mesma janela — padrão clássico de persistência/escalonamento.

## Triagem
- **Benigno:** entradas criadas por instaladores assinados em `Program Files`, tarefas da própria Microsoft.
- **Suspeito:** caminho em diretório graváveis por usuário, conta de serviço recém-criada, tarefa `onlogon` com SYSTEM.

## Vira detecção?
- Run key → `eth-t1547-001-run-key`
- Scheduled task → `eth-t1053-005-schtasks`
- Conta admin criada → `eth-t1136-001-local-admin-created` (regra EQL de sequência)

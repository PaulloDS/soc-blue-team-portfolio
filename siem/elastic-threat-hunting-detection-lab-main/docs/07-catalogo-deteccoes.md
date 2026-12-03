# 07 — Catálogo de detecções

> Gerado automaticamente por `tools/gen_catalog.py`. Não edite à mão.

**Total:** 8 regras Elastic · 8 regras Sigma.

## Regras Elastic (Detection Engine)

| rule_id | Nome | Técnica | Tática | Tipo | Severidade | Risk |
|---|---|---|---|---|---|---|
| `eth-t1003-001-lsass-access` | Acesso à memória do LSASS | T1003.001 | Credential Access | query | high | 73 |
| `eth-t1053-005-schtasks` | Criação de tarefa agendada (schtasks /create) | T1053.005 | Persistence | query | medium | 47 |
| `eth-t1059-001-powershell-encoded` | PowerShell com EncodedCommand | T1059.001 | Execution | query | medium | 47 |
| `eth-t1070-001-clear-eventlog` | Limpeza de log de eventos | T1070.001 | Defense Evasion | query | high | 73 |
| `eth-t1105-certutil-download` | Download via certutil (Ingress Tool Transfer) | T1105 | Command and Control | query | high | 73 |
| `eth-t1136-001-local-admin-created` | Conta local criada e promovida a Administrador | T1136.001 | Persistence | eql | high | 73 |
| `eth-t1547-001-run-key` | Persistência via Registry Run Key | T1547.001 | Persistence | query | medium | 47 |
| `eth-t1562-001-defender-exclusion` | Exclusão adicionada ao Windows Defender | T1562.001 | Defense Evasion | query | high | 73 |

## Regras Sigma (portáveis)

| Arquivo | Título | Técnica(s) | Nível |
|---|---|---|---|
| `certutil_download.yml` | Download de arquivo via certutil (LOLBin) | T1105 | high |
| `defender_exclusion_added.yml` | Exclusão adicionada ao Windows Defender | T1562.001 | high |
| `eventlog_cleared.yml` | Limpeza de log de eventos do Windows | T1070.001 | high |
| `local_admin_account_created.yml` | Conta local criada e adicionada a Administradores | T1136.001 | high |
| `lsass_access.yml` | Acesso suspeito à memória do LSASS | T1003.001 | high |
| `powershell_encodedcommand.yml` | PowerShell com EncodedCommand ofuscado | T1059.001 | medium |
| `registry_run_key_persistence.yml` | Persistência via Registry Run Key | T1547.001 | medium |
| `scheduled_task_creation.yml` | Criação de tarefa agendada via schtasks | T1053.005 | medium |

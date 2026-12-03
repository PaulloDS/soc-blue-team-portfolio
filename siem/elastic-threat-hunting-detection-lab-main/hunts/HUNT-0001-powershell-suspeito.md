# HUNT-0001 — PowerShell suspeito (ofuscação e download in-memory)

| Campo | Valor |
|---|---|
| **ID** | HUNT-0001 |
| **Hipótese** | Um atacante está usando `powershell.exe` para executar código ofuscado ou baixar/executar payloads em memória, sem tocar o disco. |
| **ATT&CK** | T1059.001 (Execution), T1105 (C2) |
| **Fonte de dados** | Sysmon EID 1, PowerShell EID 4104 (Script Block), Winlogbeat `powershell` module |
| **Data views** | `winlogbeat-*` |
| **Autor** | Paulo Douglas |

## Racional
Alertas fechados pegam padrões conhecidos (`-enc`). O hunting aqui procura o *comportamento* — comandos longos, uso de `IEX`, `DownloadString`, `FromBase64String`, `-w hidden` — mesmo quando não batem numa assinatura. A ideia é achar o que a regra não pega e depois virar regra (ver Detection Engineering abaixo).

## Passo 1 — Visão geral: quem executa PowerShell e como
```kql
process.name: ("powershell.exe" or "pwsh.exe")
```
Em **Discover**, agrupe por `host.name` e `process.parent.name`. Pais incomuns (ex.: `winword.exe`, `mshta.exe`, `wscript.exe` gerando PowerShell) são o primeiro pivô.

## Passo 2 — Indicadores de ofuscação na linha de comando
```kql
process.name: ("powershell.exe" or "pwsh.exe") and
process.command_line: (*-enc* or *-ec* or *FromBase64String* or *-w?hidden* or *IEX* or *Invoke-Expression* or *DownloadString* or *DownloadData* or *-nop*)
```
Triagem: linhas de comando muito longas (> 500 caracteres), presença de base64, concatenação de strings e backticks.

## Passo 3 — Conteúdo real via Script Block Logging (EID 4104)
```kql
event.code: "4104" and
powershell.file.script_block_text: (*DownloadString* or *FromBase64String* or *IEX* or *Net.WebClient* or *Reflection.Assembly*)
```
O 4104 mostra o script **decodificado** — é aqui que você confirma intenção. Correlacione pelo `host.name` e janela de tempo com o Passo 2.

## Passo 4 — PowerShell abrindo conexão de rede (Sysmon EID 3)
```kql
event.code: "3" and process.name: ("powershell.exe" or "pwsh.exe")
```
PowerShell conectando a IP externo logo após um EID 4104 com `DownloadString` fecha a cadeia execução → C2.

## Triagem e decisão
- **Benigno:** scripts de administração/assinados, pai legítimo (`explorer.exe`, `services.exe`), destino interno conhecido.
- **Suspeito → investigar:** pai anômalo, base64 que decodifica para `Net.WebClient`, destino externo.

## Vira detecção? (Detection Engineering)
- Se o padrão do Passo 2/3 for consistente e de baixo FP → promova para regra (ver `detections/elastic/eth-t1059-001-powershell-encoded.json`).
- Padrões novos encontrados aqui (ex.: `FromBase64String` sem `-enc`) → abrir nova regra seguindo `docs/05-detection-engineering.md`.

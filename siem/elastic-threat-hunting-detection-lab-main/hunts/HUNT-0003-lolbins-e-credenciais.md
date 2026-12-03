# HUNT-0003 — LOLBins e acesso a credenciais

| Campo | Valor |
|---|---|
| **ID** | HUNT-0003 |
| **Hipótese** | Um atacante abusa de binários nativos (LOLBins) para download/execução e tenta extrair credenciais do LSASS. |
| **ATT&CK** | T1105, T1218, T1003.001 |
| **Fonte de dados** | Sysmon EID 1/3/10 |
| **Data views** | `winlogbeat-*` |
| **Autor** | Paulo Douglas |

## Racional
LOLBins driblam controles porque são assinados pela Microsoft. O hunting foca no **contexto de uso** (flags, pai, destino de rede), não no binário em si.

## Passo 1 — LOLBins de transferência/execução
```kql
process.name: ("certutil.exe" or "bitsadmin.exe" or "mshta.exe" or "regsvr32.exe" or "rundll32.exe" or "msiexec.exe") and
process.command_line: (*http* or *ftp* or *urlcache* or *\/transfer* or *javascript\:* or *scrobj*)
```
Triagem por `process.parent.name` e `process.command_line`. `certutil ... urlcache ... http` é quase sempre download.

## Passo 2 — Processos "LOLBin" fazendo conexão de rede (Sysmon EID 3)
```kql
event.code: "3" and
process.name: ("certutil.exe" or "mshta.exe" or "rundll32.exe" or "regsvr32.exe")
```
Esses binários raramente deveriam falar com a internet. Avalie `destination.ip` e `destination.port` (4444, 8080, portas altas incomuns).

## Passo 3 — Acesso ao LSASS (Sysmon EID 10)
```kql
event.code: "10" and winlog.event_data.TargetImage: *lsass.exe
```
Olhe `winlog.event_data.GrantedAccess`:
- `0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff` → leitura de memória (dumping).
Filtre `SourceImage` conhecido (EDR, `MsMpEng.exe`). O que sobrar com esses acessos é prioridade máxima.

## Passo 4 — Artefatos de dump em disco (Sysmon EID 11)
```kql
event.code: "11" and (file.name: *.dmp or file.path: (*lsass* or *\\Temp\\*.dmp))
```

## Triagem
- **Benigno:** EDR/antivírus acessando LSASS; `rundll32` chamado por software assinado com DLL legítima.
- **Suspeito:** `GrantedAccess` de leitura por processo não-EDR; LOLBin com destino externo; `.dmp` relacionado a lsass.

## Vira detecção?
- certutil → `eth-t1105-certutil-download`
- LSASS → `eth-t1003-001-lsass-access`

# 04 — Simulação de adversário (emulação)

> As técnicas são executadas pelo **Atomic Red Team** (Red Canary), ferramenta pública e versionada. Este lab apenas **orquestra** a execução e registra o *ground truth*. Rode somente em VM isolada, com snapshot.

## Por que Atomic Red Team e não scripts próprios

- Cada teste é **mapeado a ATT&CK**, documentado e com rotina de **cleanup** própria.
- Reprodutível e auditável — outras pessoas conseguem rodar exatamente o mesmo teste.
- Separa claramente "quem ataca" (ferramenta externa) de "quem detecta" (o seu lab). É assim que times de Detection Engineering trabalham na prática.

## Ground truth

Toda execução grava uma linha em `reports/ground-truth.csv`:

| timestamp_utc | host | technique_id | phase | source |
|---|---|---|---|---|
| 2026-12-03T18:20:11.004Z | VITIMA01 | T1547.001 | execute | atomic-red-team |

Esse registro é o que permite **medir objetivamente** a cobertura depois (a hunt achou? a regra disparou? em quanto tempo?).

## Executando

```powershell
# 1. Importe o módulo do Atomic Red Team (ver 02-instalacao.md)
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force

# 2. Primeiro teste de baixo risco (só Discovery)
.\simulations\Run-Emulation.ps1 -Plan .\simulations\plan-discovery.txt -CheckPrereqs

# 3. Cadeia completa (revisando cada teste com -Confirm)
.\simulations\Run-Emulation.ps1 -Plan .\simulations\plan-full-chain.txt -CheckPrereqs

# 4. Limpeza ao final
.\simulations\Run-Emulation.ps1 -Plan .\simulations\plan-full-chain.txt -Cleanup
```

## Planos incluídos

| Plano | Conteúdo | Uso |
|---|---|---|
| `plan-discovery.txt` | Só Discovery (T1087.001, T1082, T1016, T1057, T1033) | primeiro smoke test de telemetria |
| `plan-full-chain.txt` | Cadeia Execution → Discovery → C2 → Persistence → Cred Access → Defense Evasion | exercício completo |

## Notas de segurança do lab

- **T1003.001 (LSASS):** com o Defender ativo o dump tende a ser **bloqueado** — e tudo bem: o bloqueio ainda gera o Sysmon EID 10, que é o que a hunt/regra procuram. Só desligue proteções se for estudar especificamente evasão, e sempre em VM descartável.
- **T1070.001 (clear log):** limpa apenas o log *Application* nos planos, preservando *Security* para a investigação.
- **Nunca** aponte a VM vítima para a internet ou rede real enquanto estiver com proteções relaxadas.

## Depois de simular
Vá para `06-medicao-cobertura.md` para gerar o relatório hunt/regra × técnica.

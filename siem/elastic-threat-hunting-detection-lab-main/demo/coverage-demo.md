# Relatório de cobertura — DEMONSTRAÇÃO (dados de exemplo)

> ⚠️ **Dados sintéticos.** Gerado por `demo/evaluate_rules.py` sobre os eventos de
> `demo/sample-events.ndjson`. Reproduz os predicados das regras (aproximação da query),
> **não** é o Elastic Detection Engine. MTTD real só se mede numa execução ao vivo
> (ver `tools/measure_coverage.py`).

- Regras avaliadas: **8**
- Regras que casaram com a telemetria de exemplo: **8** (100%)
- Alertas gerados na demo: **8**

| Regra | Técnica | Casou? | Alertas |
|---|---|---|---|
| `eth-t1003-001-lsass-access` | T1003.001 | ✅ | 1 |
| `eth-t1053-005-schtasks` | T1053.005 | ✅ | 1 |
| `eth-t1059-001-powershell-encoded` | T1059.001 | ✅ | 1 |
| `eth-t1070-001-clear-eventlog` | T1070.001 | ✅ | 1 |
| `eth-t1105-certutil-download` | T1105 | ✅ | 1 |
| `eth-t1136-001-local-admin-created` | T1136.001 | ✅ | 1 |
| `eth-t1547-001-run-key` | T1547.001 | ✅ | 1 |
| `eth-t1562-001-defender-exclusion` | T1562.001 | ✅ | 1 |

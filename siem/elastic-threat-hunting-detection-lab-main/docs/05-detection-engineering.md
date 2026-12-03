# 05 — Detection Engineering

> Detection Engineering é transformar os achados do hunting em **regras reutilizáveis, versionadas e testadas**.

## Ciclo de vida de uma regra

1. **Origem** — um achado de hunting com padrão consistente e baixo FP.
2. **Especificação** — técnica ATT&CK, fonte de dados, lógica, falsos positivos conhecidos.
3. **Implementação** — escreva em **Sigma** (portável) e/ou direto no formato do **Elastic Detection Engine**.
4. **Teste** — `pytest` valida o schema; a emulação valida que a regra dispara de fato.
5. **Versionamento** — a regra vive no Git; mudanças via commit/PR.
6. **Tuning** — ajuste filtros a partir dos falsos positivos observados.

## Dois formatos, um propósito

| | Sigma (`detections/sigma/`) | Elastic (`detections/elastic/`) |
|---|---|---|
| **Papel** | Fonte portável, legível, agnóstica de SIEM | Regra executável no Detection Engine |
| **Formato** | YAML | JSON → NDJSON |
| **Vantagem** | Converte para vários SIEMs (`sigma convert`) | Dispara alerta, mapeia ATT&CK na UI |

> As regras Sigma podem ser convertidas para a query do Elastic com o `sigma-cli` (pySigma + backend Elasticsearch). As regras Elastic deste repo já vêm prontas no formato nativo para importação direta.

## Anatomia de uma regra Elastic (deste lab)

```json
{
  "rule_id": "eth-t1105-certutil-download",
  "name": "Download via certutil (Ingress Tool Transfer)",
  "type": "query",            // query | eql | threshold | threat_match
  "language": "kuery",
  "query": "process.name:\"certutil.exe\" and process.command_line:(*urlcache* ...)",
  "risk_score": 73,
  "severity": "high",
  "index": ["winlogbeat-*", ".ds-winlogbeat-*", "logs-*"],
  "threat": [ { "framework": "MITRE ATT&CK", "technique": [{"id": "T1105"}] } ]
}
```

- **`type: eql`** para correlação temporal. Ex.: `eth-t1136-001-local-admin-created` usa `sequence ... with maxspan=5m` para ligar "conta criada" (4720) a "adicionada a Administradores" (4732).
- **`threat`** alimenta o mapa de cobertura ATT&CK no Kibana e no relatório deste repo.

## Catálogo de regras

Ver [`docs/07-catalogo-deteccoes.md`](07-catalogo-deteccoes.md) para a lista completa com técnica, severidade e falsos positivos.

## Escrevendo uma regra nova (checklist)

- [ ] Partiu de um achado real de hunting? (link para o HUNT-xxxx)
- [ ] Tem técnica ATT&CK e tática mapeadas?
- [ ] Falsos positivos conhecidos documentados e filtrados?
- [ ] `pytest -q` passa (schema válido, id único)?
- [ ] A emulação faz a regra disparar? (`tools/measure_coverage.py`)
- [ ] Sigma **e** Elastic atualizados, NDJSON regerado?

## Automação

```bash
python3 tools/gen_elastic_rules.py   # (re)gera os JSON a partir da definição única
python3 tools/build_ndjson.py        # empacota em NDJSON
pytest -q                            # valida tudo
./tools/deploy_rules.sh              # importa no Kibana
```

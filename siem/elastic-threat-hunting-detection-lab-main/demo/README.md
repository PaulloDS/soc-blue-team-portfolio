# Demonstração (dados de exemplo)

> ⚠️ **Leia isto.** Tudo nesta pasta usa **dados sintéticos de exemplo**, criados para
> demonstrar o fluxo do lab **sem um cluster Elastic rodando**. Os eventos **não** são
> telemetria real de uma VM, e os dashboards são **renderizações do próprio lab**, não
> capturas de uma instância Kibana ao vivo. Para evidências reais, rode a stack conforme
> `docs/02-instalacao.md` e substitua os PNGs em `assets/screenshots/` pelos seus prints.

## O que tem aqui

| Arquivo | O que é |
|---|---|
| `seed_events.py` | Gera `sample-events.ndjson` — eventos ECS de exemplo (1 cadeia de ataque + ruído benigno) |
| `sample-events.ndjson` | Os eventos de exemplo (13 eventos, host `VITIMA01`) |
| `evaluate_rules.py` | Roda os **predicados reais** das regras contra os eventos e gera o relatório |
| `coverage-demo.md` | Relatório de cobertura (resultado real do matcher sobre os dados de exemplo) |
| `alerts-demo.json` | Alertas gerados na demo |
| `build_dashboards.py` | Monta os dashboards HTML e exporta os PNGs |
| `dashboard-*.html` | Dashboards de demonstração (rotulados) |

## Reproduzir

```bash
python3 demo/seed_events.py
python3 demo/evaluate_rules.py
python3 demo/build_dashboards.py   # requer playwright p/ gerar PNG; sem ele, só o HTML
```

## Honestidade metodológica

O `evaluate_rules.py` é um **matcher leve** que reproduz os predicados KQL/EQL das regras —
serve para validar que a lógica casa com a telemetria esperada e ilustrar o relatório. Ele
**não** é o Elastic Detection Engine e **não** mede MTTD (tempo de detecção), que só faz
sentido numa execução ao vivo (ver `tools/measure_coverage.py`). A separação é proposital:
o que é computado de verdade aparece como resultado; o que depende do cluster real fica
explicitamente marcado como pendente de execução.

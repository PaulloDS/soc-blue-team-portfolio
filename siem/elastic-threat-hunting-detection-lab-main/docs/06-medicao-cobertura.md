# 06 — Medição de cobertura

> O que diferencia um lab de portfólio de um "tutorial copiado": **métrica objetiva**. Aqui você prova que a detecção funciona e mede o tempo de detecção.

## Como funciona

`tools/measure_coverage.py` cruza o **ground truth** das simulações (`reports/ground-truth.csv`) com os **alertas** do Detection Engine, por técnica ATT&CK e janela de tempo.

```bash
pip install requests
export KIBANA_URL=http://192.168.56.10:5601 ELASTIC_USER=elastic ELASTIC_PASSWORD='SENHA'
python3 tools/measure_coverage.py --ground-truth reports/ground-truth.csv --window-min 30
```

## Saída (exemplo)

```markdown
# Relatório de cobertura de detecção

- Técnicas emuladas: 8
- Detectadas: 7 (88%)

| Técnica   | Detectada | MTTD | # alertas |
|-----------|-----------|------|-----------|
| T1059.001 | ✅        | 312s | 1         |
| T1105     | ✅        | 298s | 1         |
| T1547.001 | ✅        | 305s | 1         |
| T1053.005 | ✅        | 301s | 1         |
| T1003.001 | ✅        | 290s | 2         |
| T1562.001 | ✅        | 308s | 1         |
| T1070.001 | ✅        | 295s | 1         |
| T1136.001 | ❌        | -    | 0         |
```
> (valores ilustrativos — o seu relatório real é gerado a partir do seu cluster.)

## Métricas que você passa a ter

| Métrica | O que diz |
|---|---|
| **% de cobertura** | Quantas técnicas emuladas geraram alerta |
| **MTTD** (Mean Time To Detect) | Quão rápido a regra disparou após a execução |
| **Gaps** | Técnicas sem detecção → próximo item do backlog de Detection Engineering |

## Do gap ao backlog

Técnica com ❌ → abra um hunt (`hunts/`) para entender a telemetria disponível, depois uma regra (`docs/05`). O MTTD alto (ex.: regra com `interval` grande) → ajuste `interval`/`from` da regra.

## Mapa de cobertura ATT&CK (navigator)

Gere o layer para o MITRE ATT&CK Navigator a partir das regras:
```bash
python3 tools/export_navigator.py   # produz reports/attack-navigator-layer.json
```
Importe em `mitre-attack.github.io/attack-navigator` para visualizar a cobertura do lab no mapa de táticas/técnicas.

# 03 — Threat Hunting

> Hunting é a busca **proativa** por comportamento malicioso que passou pelas defesas, guiada por hipótese — não por alertas pré-existentes.

## O método (PEAK / hipótese)

1. **Hipótese** — uma afirmação testável sobre atividade adversária. Ex.: *"um atacante está usando LOLBins para baixar ferramentas"*.
2. **Fonte de dados** — quais eventos provam/refutam a hipótese (Sysmon EID 3, process_creation...).
3. **Consulta e pivôs** — comece amplo, refine; use **stacking** (contagem por frequência: o raro é suspeito).
4. **Triagem** — separe benigno de suspeito com critérios explícitos.
5. **Desfecho** — documentar achados e, quando houver padrão de baixo FP, **virar detecção** (ver `05-detection-engineering.md`).

## Loop virtuoso Hunting → Detection

```
   Hipótese ──▶ Hunt (Discover) ──▶ Achado ──▶ Padrão de baixo FP?
                                                   │ sim
                                                   ▼
                                            Regra de detecção ──▶ Alerta automatizado
                                                   │
                                                   ▼
                                       cobre o conhecido; libera o hunting
                                       para procurar o desconhecido ◀────────┘
```

## Catálogo de hunts deste lab

| Hunt | Hipótese | ATT&CK |
|---|---|---|
| [HUNT-0001](../hunts/HUNT-0001-powershell-suspeito.md) | PowerShell ofuscado / download in-memory | T1059.001, T1105 |
| [HUNT-0002](../hunts/HUNT-0002-persistencia.md) | Persistência recém-criada (Run key, task, serviço, conta) | T1547.001, T1053.005, T1136.001 |
| [HUNT-0003](../hunts/HUNT-0003-lolbins-e-credenciais.md) | LOLBins + acesso a credenciais (LSASS) | T1105, T1218, T1003.001 |

## Boas práticas de hunting no Kibana

- **Discover + data view `winlogbeat-*`**: ajuste o time range para a janela da simulação.
- **Salve as consultas** (Saved Searches) para repetir o hunt — reprodutibilidade é meio caminho para virar regra.
- **Stacking rápido:** use *Field statistics* ou *Visualize* → *Top values* de `registry.data.strings`, `process.command_line`, `destination.ip`.
- **Pivô por host e por tempo:** ache um indicador, fixe `host.name` e expanda a janela para reconstruir a timeline do ataque.
- **ES|QL** (Elastic 8.11+) é ótimo para agregação em hunt. Exemplo — top binários conectando à rede:
  ```esql
  FROM winlogbeat-*
  | WHERE event.code == "3"
  | STATS conexoes = COUNT(*) BY process.name, destination.ip
  | SORT conexoes DESC
  ```

## Entregável de cada hunt
Preencha no arquivo do hunt: achados, verdadeiros/falsos positivos, e se gerou (ou não) uma regra nova. É isso que demonstra a competência de **threat hunting** no portfólio.

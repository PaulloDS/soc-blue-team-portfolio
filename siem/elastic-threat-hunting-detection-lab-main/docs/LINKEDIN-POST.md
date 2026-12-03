# Post para LinkedIn

> Rascunho pronto para publicar. Insira o link do repositório e 2–3 prints (Kibana Discover durante um hunt, a lista de regras habilitadas no Detection Engine, e o relatório de cobertura com o MTTD).

---

🛡️ Montei um laboratório completo de Blue Team unindo as duas pontas que todo SOC precisa: **Threat Hunting** e **Detection Engineering**.

A ideia não foi só "subir um Elastic e ver log". Foi fechar o ciclo e **medir**:

→ Emulo técnicas reais de adversário com Atomic Red Team (mapeadas ao MITRE ATT&CK)
→ Caço o comportamento na telemetria (Sysmon + Windows Event Logs + PowerShell Script Block) no Kibana, guiado por hipótese
→ Transformo cada achado em regra de detecção versionada (Sigma + Elastic Detection Engine)
→ E aí o pulo do gato: cruzo o "ground truth" das simulações com os alertas para calcular **% de cobertura e MTTD (tempo médio de detecção)**

O que entrou no projeto:
✅ Stack Elastic em Docker (ES + Kibana, segurança habilitada)
✅ Sysmon + Advanced Audit Policy + Winlogbeat normalizando para ECS
✅ 3 playbooks de hunting (PowerShell ofuscado, persistência, LOLBins + LSASS)
✅ 8 regras de detecção cobrindo Execution → Persistence → Credential Access → Defense Evasion
✅ Suíte de testes (pytest) validando schema e mapeamento ATT&CK + CI no GitHub

A sacada que levo desse lab: **hunting e detection engineering não competem, se retroalimentam**. O hunting acha o desconhecido; a engenharia de detecção "congela" o conhecido em regra — e libera o caçador para procurar a próxima coisa.

Tudo em VM isolada, uso estritamente educacional, código aberto no repositório 👇
🔗 [LINK DO REPOSITÓRIO]

#CyberSecurity #ThreatHunting #DetectionEngineering #BlueTeam #SOC #ElasticStack #MITREATTACK #Sysmon #SIEM

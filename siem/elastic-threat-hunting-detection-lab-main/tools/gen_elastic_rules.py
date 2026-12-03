#!/usr/bin/env python3
"""Gera as regras do Elastic Detection Engine (arquivos JSON) a partir de uma definição única.

Cada regra usa campos ECS (produzidos pelos módulos do Winlogbeat: sysmon/security/powershell).
Rode com:  python3 tools/gen_elastic_rules.py
Depois empacote em NDJSON:  python3 tools/build_ndjson.py
"""
from __future__ import annotations
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "detections" / "elastic"
OUT.mkdir(parents=True, exist_ok=True)

COMMON = {
    "author": ["Paulo Douglas"],
    "license": "DRL",
    "from": "now-9m",
    "interval": "5m",
    "enabled": True,
    "risk_score": 47,
    "severity": "medium",
    "to": "now",
    "max_signals": 100,
    "index": ["winlogbeat-*", ".ds-winlogbeat-*", "logs-*"],
    "version": 1,
}

RULES = [
    {
        "rule_id": "eth-t1059-001-powershell-encoded",
        "name": "PowerShell com EncodedCommand",
        "description": "Execução de PowerShell com argumento -EncodedCommand (base64), comum em loaders e execução ofuscada.",
        "type": "query",
        "language": "kuery",
        "query": (
            'process.name:("powershell.exe" or "pwsh.exe") and '
            'process.command_line:(*-enc* or *-ec * or *-EncodedCommand*)'
        ),
        "severity": "medium",
        "risk_score": 47,
        "threat_tid": "T1059.001",
        "threat_name": "Command and Scripting Interpreter: PowerShell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
    },
    {
        "rule_id": "eth-t1105-certutil-download",
        "name": "Download via certutil (Ingress Tool Transfer)",
        "description": "Uso do certutil para baixar arquivos a partir de uma URL (urlcache/verifyctl).",
        "type": "query",
        "language": "kuery",
        "query": (
            'process.name:"certutil.exe" and '
            'process.command_line:(*urlcache* or *verifyctl*) and '
            'process.command_line:(*http\\:* or *ftp\\:*)'
        ),
        "severity": "high",
        "risk_score": 73,
        "threat_tid": "T1105",
        "threat_name": "Ingress Tool Transfer",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
    },
    {
        "rule_id": "eth-t1547-001-run-key",
        "name": "Persistência via Registry Run Key",
        "description": "Criação/alteração de valor em chaves Run/RunOnce (persistência em logon).",
        "type": "query",
        "language": "kuery",
        "query": (
            'event.category:registry and '
            'registry.path:(*\\\\CurrentVersion\\\\Run\\\\* or *\\\\CurrentVersion\\\\RunOnce\\\\*)'
        ),
        "severity": "medium",
        "risk_score": 47,
        "threat_tid": "T1547.001",
        "threat_name": "Registry Run Keys / Startup Folder",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
    },
    {
        "rule_id": "eth-t1053-005-schtasks",
        "name": "Criação de tarefa agendada (schtasks /create)",
        "description": "Criação de tarefa agendada por linha de comando, usada para persistência e execução.",
        "type": "query",
        "language": "kuery",
        "query": 'process.name:"schtasks.exe" and process.command_line:*\\/create*',
        "severity": "medium",
        "risk_score": 47,
        "threat_tid": "T1053.005",
        "threat_name": "Scheduled Task",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
    },
    {
        "rule_id": "eth-t1003-001-lsass-access",
        "name": "Acesso à memória do LSASS",
        "description": "Processo abrindo handle para lsass.exe com direitos compatíveis com dumping de credenciais (Sysmon EID 10).",
        "type": "query",
        "language": "kuery",
        "query": (
            'event.code:"10" and winlog.event_data.TargetImage:*lsass.exe and '
            'winlog.event_data.GrantedAccess:("0x1010" or "0x1410" or "0x1438" or "0x143a" or "0x1fffff") and '
            'not process.name:("MsMpEng.exe" or "wmiprvse.exe" or "taskmgr.exe")'
        ),
        "severity": "high",
        "risk_score": 73,
        "threat_tid": "T1003.001",
        "threat_name": "OS Credential Dumping: LSASS Memory",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    {
        "rule_id": "eth-t1562-001-defender-exclusion",
        "name": "Exclusão adicionada ao Windows Defender",
        "description": "Add-MpPreference/Set-MpPreference adicionando exclusão no Defender (evasão de defesa).",
        "type": "query",
        "language": "kuery",
        "query": (
            'process.command_line:(*Add-MpPreference* or *Set-MpPreference*) and '
            'process.command_line:*Exclusion*'
        ),
        "severity": "high",
        "risk_score": 73,
        "threat_tid": "T1562.001",
        "threat_name": "Impair Defenses: Disable or Modify Tools",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
    },
    {
        "rule_id": "eth-t1070-001-clear-eventlog",
        "name": "Limpeza de log de eventos",
        "description": "Log de eventos limpo via evento nativo 1102/104 ou wevtutil cl / Clear-EventLog.",
        "type": "query",
        "language": "kuery",
        "query": (
            '(event.code:("1102" or "104")) or '
            '(process.command_line:*wevtutil* and process.command_line:*cl*) or '
            'process.command_line:*Clear-EventLog*'
        ),
        "severity": "high",
        "risk_score": 73,
        "threat_tid": "T1070.001",
        "threat_name": "Indicator Removal: Clear Windows Event Logs",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
    },
    {
        "rule_id": "eth-t1136-001-local-admin-created",
        "name": "Conta local criada e promovida a Administrador",
        "description": "Sequência: conta local criada (4720) seguida de adição a grupo de administradores (4732).",
        "type": "eql",
        "language": "eql",
        "query": (
            'sequence by winlog.computer_name with maxspan=5m\n'
            '  [any where event.code == "4720"]\n'
            '  [any where event.code == "4732" and '
            '(winlog.event_data.TargetUserName : "*Administrators*" or '
            'winlog.event_data.TargetUserName : "*Administradores*")]'
        ),
        "severity": "high",
        "risk_score": 73,
        "threat_tid": "T1136.001",
        "threat_name": "Create Account: Local Account",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
    },
]


def build(rule: dict) -> dict:
    doc = dict(COMMON)
    doc.update({
        "rule_id": rule["rule_id"],
        "name": rule["name"],
        "description": rule["description"],
        "type": rule["type"],
        "language": rule["language"],
        "query": rule["query"],
        "severity": rule["severity"],
        "risk_score": rule["risk_score"],
        "tags": ["ETH-Lab", f"mitre-{rule['threat_tid']}"],
        "threat": [{
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": rule["tactic_id"],
                "name": rule["tactic_name"],
                "reference": f"https://attack.mitre.org/tactics/{rule['tactic_id']}/",
            },
            "technique": [{
                "id": rule["threat_tid"],
                "name": rule["threat_name"],
                "reference": f"https://attack.mitre.org/techniques/{rule['threat_tid'].replace('.', '/')}/",
            }],
        }],
    })
    if rule["type"] != "eql":
        doc["filters"] = []
    return doc


def main() -> None:
    for rule in RULES:
        doc = build(rule)
        path = OUT / f"{rule['rule_id']}.json"
        path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"escrito: {path.relative_to(OUT.parent.parent)}")


if __name__ == "__main__":
    main()

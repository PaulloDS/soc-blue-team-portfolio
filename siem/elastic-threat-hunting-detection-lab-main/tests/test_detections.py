"""Testes de integridade das detecções (Sigma + Elastic) e artefatos do lab.

Rode: pytest -q
Não exige um cluster Elastic — valida apenas os arquivos do repositório.
"""
from __future__ import annotations
import json
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "detections" / "sigma"
ELASTIC_DIR = ROOT / "detections" / "elastic"
NDJSON = ELASTIC_DIR / "eth-lab-rules.ndjson"

TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

sigma_files = sorted(SIGMA_DIR.glob("*.yml"))
elastic_files = sorted(ELASTIC_DIR.glob("*.json"))


def load_yaml(path: pathlib.Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Sigma
# --------------------------------------------------------------------------- #
def test_sigma_files_exist():
    assert sigma_files, "nenhuma regra Sigma encontrada"


@pytest.mark.parametrize("path", sigma_files, ids=lambda p: p.name)
def test_sigma_valid(path: pathlib.Path):
    rule = load_yaml(path)
    for field in ("title", "id", "status", "description", "logsource", "detection", "level"):
        assert field in rule, f"{path.name}: falta o campo '{field}'"
    assert UUID_RE.match(rule["id"]), f"{path.name}: id não é UUID"
    assert rule["level"] in {"informational", "low", "medium", "high", "critical"}
    assert "condition" in rule["detection"], f"{path.name}: detection sem 'condition'"


@pytest.mark.parametrize("path", sigma_files, ids=lambda p: p.name)
def test_sigma_mitre_tags(path: pathlib.Path):
    rule = load_yaml(path)
    tags = rule.get("tags", [])
    tech = [t for t in tags if t.startswith("attack.t")]
    assert tech, f"{path.name}: sem tag de técnica ATT&CK"
    for t in tech:
        code = t.replace("attack.", "").upper()
        assert TECH_RE.match(code), f"{path.name}: técnica malformada '{t}'"


def test_sigma_ids_unique():
    ids = [load_yaml(p)["id"] for p in sigma_files]
    assert len(ids) == len(set(ids)), "IDs Sigma duplicados"


# --------------------------------------------------------------------------- #
# Elastic
# --------------------------------------------------------------------------- #
def test_elastic_files_exist():
    assert elastic_files, "nenhuma regra Elastic encontrada"


@pytest.mark.parametrize("path", elastic_files, ids=lambda p: p.name)
def test_elastic_valid(path: pathlib.Path):
    rule = json.loads(path.read_text(encoding="utf-8"))
    for field in ("rule_id", "name", "description", "type", "query", "risk_score",
                  "severity", "index", "threat"):
        assert field in rule, f"{path.name}: falta o campo '{field}'"
    assert rule["type"] in {"query", "eql", "threshold", "threat_match"}
    assert rule["severity"] in {"low", "medium", "high", "critical"}
    assert 0 <= rule["risk_score"] <= 100
    assert isinstance(rule["index"], list) and rule["index"]


@pytest.mark.parametrize("path", elastic_files, ids=lambda p: p.name)
def test_elastic_threat_mapping(path: pathlib.Path):
    rule = json.loads(path.read_text(encoding="utf-8"))
    threat = rule["threat"][0]
    assert threat["framework"] == "MITRE ATT&CK"
    tech = threat["technique"][0]["id"]
    assert TECH_RE.match(tech), f"{path.name}: técnica malformada '{tech}'"
    assert threat["tactic"]["id"].startswith("TA")


def test_elastic_rule_ids_unique():
    ids = [json.loads(p.read_text(encoding="utf-8"))["rule_id"] for p in elastic_files]
    assert len(ids) == len(set(ids)), "rule_id duplicados"


# --------------------------------------------------------------------------- #
# NDJSON empacotado
# --------------------------------------------------------------------------- #
def test_ndjson_matches_rule_count():
    assert NDJSON.exists(), "NDJSON não gerado (rode tools/build_ndjson.py)"
    lines = [l for l in NDJSON.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == len(elastic_files), "NDJSON desatualizado vs regras JSON"
    for l in lines:
        json.loads(l)  # cada linha deve ser JSON válido


def test_ndjson_rule_ids_match_sources():
    src_ids = {json.loads(p.read_text(encoding="utf-8"))["rule_id"] for p in elastic_files}
    nd_ids = {json.loads(l)["rule_id"]
              for l in NDJSON.read_text(encoding="utf-8").splitlines() if l.strip()}
    assert src_ids == nd_ids


# --------------------------------------------------------------------------- #
# Cross-check: toda técnica emulada tem pelo menos uma detecção
# --------------------------------------------------------------------------- #
def test_emulated_techniques_have_detection():
    plan = ROOT / "simulations" / "plan-full-chain.txt"
    techs = set()
    for line in plan.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            techs.add(line)

    covered = set()
    for p in elastic_files:
        rule = json.loads(p.read_text(encoding="utf-8"))
        covered.add(rule["threat"][0]["technique"][0]["id"])

    # Base de técnica (ex.: T1087.001 é coberta por T1087? aqui exigimos match por técnica detectada
    # ou por sua técnica-pai). Discovery (T1087.x/T1082/T1057) é alvo de hunting, não de regra fechada.
    hunting_only = {"T1087.001", "T1082", "T1057", "T1016", "T1033"}
    expected = techs - hunting_only
    missing = {t for t in expected if t not in covered}
    assert not missing, f"Técnicas emuladas sem regra de detecção: {sorted(missing)}"

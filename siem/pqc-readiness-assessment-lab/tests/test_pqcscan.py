"""Testes do pqcscan — rodam offline (sem lab no ar) sobre fixtures de varreduras reais."""
import json
import struct
from pathlib import Path

import pytest

from pqcscan import catalog, cbom, code_scan, external, risk, ssh_probe, tls_probe, validate

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def inv_b():
    return json.loads((FIX / "inventory-baseline.json").read_text())


@pytest.fixture(scope="module")
def inv_r():
    return json.loads((FIX / "inventory-remediated.json").read_text())


@pytest.fixture(scope="module")
def ass_b(inv_b):
    return risk.assess(inv_b)


@pytest.fixture(scope="module")
def ass_r(inv_r):
    return risk.assess(inv_r)


# ------------------------------------------------------------------ catálogo
@pytest.mark.parametrize("gid,name,q", [(4588, "X25519MLKEM768", "hybrid"), (4589, "SecP384r1MLKEM1024", "hybrid"),
                                        (29, "x25519", "shor"), (23, "secp256r1", "shor"), (513, "MLKEM768", "resistant")])
def test_group_ids(gid, name, q):
    g = catalog.group_info(gid)
    assert g["name"] == name and g["quantum"] == q


def test_group_aliases():
    assert catalog.group_info("prime256v1")["name"] == "secp256r1"
    assert catalog.group_info("X25519MLKEM768")["quantum"] == "hybrid"


@pytest.mark.parametrize("cipher,kex,classical", [
    ("AES128-SHA", "RSA", "weak"), ("DES-CBC3-SHA", "RSA", "broken"),
    ("ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE", "ok"), ("TLS_AES_256_GCM_SHA384", "tls13", "ok")])
def test_cipher_info(cipher, kex, classical):
    c = catalog.cipher_info(cipher)
    assert (c["kex"], c["classical"]) == (kex, classical)


def test_pubkey_classification():
    assert catalog.pubkey_info("RSA", 1024)["classical"] == "broken"
    assert catalog.pubkey_info("RSA", 3072)["cnsa1"] is True
    assert catalog.pubkey_info("EC", 384, "secp384r1")["cnsa1"] is True
    assert catalog.pubkey_info("EC", 256, "secp256r1")["cnsa1"] is False
    assert catalog.pubkey_info("ML-DSA-65", None)["quantum"] == "resistant"


def test_sigalg_weak_hash():
    assert catalog.sigalg_info("sha1WithRSAEncryption")["classical"] == "broken"
    assert catalog.sigalg_info("ecdsa-with-SHA384")["classical"] == "ok"
    assert catalog.sigalg_info("ML-DSA-65")["quantum"] == "resistant"


def test_nist_qsl():
    assert catalog.nist_qsl("RSA-2048") == 0
    assert catalog.nist_qsl("X25519MLKEM768") == 3
    assert catalog.nist_qsl("SecP384r1MLKEM1024") == 5


# ------------------------------------------------------------------ parsers
def test_parse_tls13_hybrid():
    out = ("Peer signature type: mldsa65\nNegotiated TLS1.3 group: X25519MLKEM768\n"
           "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\n")
    r = tls_probe.parse_handshake(out)
    assert r["ok"] and r["group"] == "X25519MLKEM768" and r["protocol"] == "TLSv1.3" and r["peer_sig"] == "mldsa65"


def test_parse_tls12_ecdh():
    out = "Peer Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\n"
    r = tls_probe.parse_handshake(out)
    assert r["group"] == "prime256v1" and r["cipher"].startswith("ECDHE")


def test_parse_static_rsa_and_failure():
    r = tls_probe.parse_handshake("New, SSLv3, Cipher is AES128-SHA\nProtocol: TLSv1\n")
    assert r["ok"] and r["group"] == "RSA-key-transport" and r["protocol"] == "TLSv1"
    assert not tls_probe.parse_handshake("New, (NONE), Cipher is (NONE)\n")["ok"]


def test_parse_kexinit():
    lists = ["sntrup761x25519-sha512@openssh.com,curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com",
             "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
             "none", "none", "", ""]
    payload = bytes([20]) + b"\x00" * 16 + b"".join(struct.pack(">I", len(x)) + x.encode() for x in lists)
    k = ssh_probe.parse_kexinit(payload)
    assert k["kex"][0] == "sntrup761x25519-sha512@openssh.com" and k["hostkey"] == ["ssh-ed25519"]
    assert catalog.ssh_kex_info(k["kex"][0])["quantum"] == "hybrid"


def test_testssl_artifacts_are_not_findings():
    t = external.parse_testssl(FIX / "testssl-sample.json")
    assert any(g["id"] == "FS_KEMs" for g in t["groups"])
    assert all(n["finding"] for n in t["notable"])            # nada sem texto vira achado
    assert any(a["id"] == "FS_TLS13_sig_algs" for a in t["artifacts"])


# ------------------------------------------------------------------ scanner de código
def test_code_scan_finds_planted_dependencies():
    hits = code_scan.scan(ROOT / "lab/apps/payments-api")
    rules = {h["rule"] for h in hits}
    for r in ("PY-RSA-OAEP", "PY-ECDH", "PY-JWT-RS", "PY-MD5", "JS-SIGN-SHA1", "CFG-TLS-OLD", "PY-AES128"):
        assert r in rules, r
    oaep = next(h for h in hits if h["rule"] == "PY-RSA-OAEP")
    assert oaep["usage"] == "encryption" and oaep["quantum"] == "shor"


# ------------------------------------------------------------------ modelo de risco
@pytest.mark.parametrize("x,y,z,exp", [(10, 2, 10, 5), (6, 2, 10, 4), (3, 2, 10, 3), (1, 1, 10, 2)])
def test_mosca(x, y, z, exp):
    assert risk.mosca_likelihood(x, y, z) == exp


@pytest.mark.parametrize("score,lvl", [(25, "Crítico"), (20, "Crítico"), (15, "Alto"), (12, "Alto"),
                                       (8, "Médio"), (4, "Baixo"), (0, "Info")])
def test_levels(score, lvl):
    assert risk.level(score) == lvl


def _rules(ass, asset):
    return {f["rule"] for f in ass["findings"] if f["asset"] == asset}


def test_baseline_expected_findings(ass_b):
    assert {"T01", "T03", "T04", "C01", "C02", "C05"} <= _rules(ass_b, "legacy-portal")
    assert {"T03", "T04", "T05"} <= _rules(ass_b, "corp-web")
    assert {"S01", "S02"} <= _rules(ass_b, "vpn-ssh")
    assert {"K01", "K02", "K07", "K08"} <= _rules(ass_b, "payments-api-code")
    assert not [f for f in ass_b["findings"] if f["category"] == "OK"]   # nada PQ no baseline


def test_remediated_controls(ass_r):
    assert "T06" in _rules(ass_r, "corp-web") and "T06" in _rules(ass_r, "api-gateway")
    assert "S04" in _rules(ass_r, "vpn-ssh")
    assert {"T06", "C07"} <= _rules(ass_r, "pq-internal")
    assert "T01" not in _rules(ass_r, "legacy-portal")
    assert "T04" in _rules(ass_r, "legacy-portal")  # sistema travado: risco residual reportado


def test_rsa_ecc_alone_is_never_classical_vuln(ass_b):
    """Princípio do projeto: RSA/ECC saudável não é 'vulnerabilidade de hoje'."""
    for f in ass_b["findings"]:
        if f["rule"] in ("C03", "T04", "S02", "K01", "K02", "C04"):
            assert f["category"] in ("HNDL", "AUTH")


def test_every_finding_is_actionable(ass_b, ass_r):
    for f in ass_b["findings"] + ass_r["findings"]:
        assert 1 <= f["nsa_action"] <= 6 and f["recommendation"] and f["evidence"]
        assert f["score"] == f["likelihood"] * f["impact"]


def test_sensitivity_to_crqc_horizon(inv_b):
    near = risk.assess({**inv_b, "crqc_horizon_years": 5})["summary"]["total_score"]
    far = risk.assess({**inv_b, "crqc_horizon_years": 30})["summary"]["total_score"]
    assert near > far


# ------------------------------------------------------------------ CBOM e validação
def test_cbom_structure(inv_r):
    b = cbom.build(inv_r)
    assert b["bomFormat"] == "CycloneDX" and b["specVersion"] == "1.6"
    refs = [c["bom-ref"] for c in b["components"]]
    assert len(refs) == len(set(refs))
    algos = {c["name"]: c for c in b["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    assert algos["X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert algos["RSA-2048"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert any(c.get("cryptoProperties", {}).get("assetType") == "certificate" for c in b["components"])


def test_validation(inv_b, inv_r, ass_b, ass_r):
    v = validate.compare(inv_b, inv_r, ass_b, ass_r)
    assert v["failed"] == 0 and v["exceptions"] == 2 and v["passed"] >= 15
    assert v["score_after"] < v["score_before"]
    assert "pq-internal" in v["new_assets"]

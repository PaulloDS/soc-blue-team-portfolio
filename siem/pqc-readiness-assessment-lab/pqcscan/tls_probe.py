"""Sonda TLS ativa baseada no `openssl s_client`.

Por que s_client e não o módulo `ssl` do Python? Porque o Python usa a libssl do
sistema (frequentemente < 3.5) e não consegue oferecer grupos ML-KEM. Aqui o binário
é configurável (OPENSSL_BIN) — aponte para um OpenSSL >= 3.5 para enxergar PQC.
"""
from __future__ import annotations

import os
import re
import subprocess

from . import catalog

OPENSSL_BIN = os.environ.get("OPENSSL_BIN", "openssl")
PROTO_FLAGS = {"TLSv1": "-tls1", "TLSv1.1": "-tls1_1", "TLSv1.2": "-tls1_2", "TLSv1.3": "-tls1_3"}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _sclient(host: str, port: int, sni: str | None, extra: list[str], timeout: int = 8) -> str:
    cmd = [OPENSSL_BIN, "s_client", "-connect", f"{host}:{port}"]
    if sni:
        cmd += ["-servername", sni]
    cmd += extra
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
        return p.stdout + "\n" + p.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def parse_handshake(out: str) -> dict:
    """Extrai o resultado do handshake da saída do s_client (formatos OpenSSL 3.0–3.5)."""
    r = {"ok": False, "protocol": None, "cipher": None, "group": None,
         "peer_sig": None, "peer_digest": None}
    m = re.search(r"Cipher is (\S+)", out)
    if m and m.group(1) != "(NONE)":
        r["ok"] = True
        r["cipher"] = m.group(1)
    m = re.search(r"^\s*Protocol\s*:\s*(\S+)", out, re.M) or re.search(r"^Protocol: (\S+)", out, re.M)
    if m:
        r["protocol"] = m.group(1)
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
    if m:
        r["group"] = m.group(1)
    else:
        m = re.search(r"(?:Peer|Server) Temp Key: ([^,\n]+)(?:, ([^,\n]+))?", out)
        if m:
            first, second = m.group(1).strip(), (m.group(2) or "").strip()
            # "ECDH, prime256v1, 256 bits" | "X25519, 253 bits" | "DH, 2048 bits"
            r["group"] = second if first in ("ECDH", "DH") and second and "bits" not in second else first
    m = re.search(r"Peer signature type: (\S+)", out)
    if m:
        r["peer_sig"] = m.group(1)
    m = re.search(r"Peer signing digest: (\S+)", out)
    if m:
        r["peer_digest"] = m.group(1)
    if r["ok"] and r["cipher"] and not r["group"]:
        info = catalog.cipher_info(r["cipher"])
        if info["kex"] == "RSA":
            r["group"] = "RSA-key-transport"
    return r


def client_supports_pq() -> bool:
    try:
        out = subprocess.run([OPENSSL_BIN, "list", "-kem-algorithms"], capture_output=True,
                             text=True, timeout=10).stdout
        return "X25519MLKEM768" in out
    except Exception:  # noqa: BLE001
        return False


def probe(host: str, port: int, sni: str | None = None) -> dict:
    """Executa a bateria completa de sondas TLS contra um endpoint."""
    res: dict = {"host": host, "port": port, "sni": sni, "openssl_client": OPENSSL_BIN}
    legacy = "ALL:@SECLEVEL=0"

    # 1) Handshake padrão (o que um cliente moderno negocia)
    out = _sclient(host, port, sni, ["-showcerts"])
    res["default"] = parse_handshake(out)
    res["certificates_pem"] = PEM_RE.findall(out)
    if not res["default"]["ok"]:
        # servidor pode recusar o perfil padrão do cliente (ex.: só TLS 1.0) — tenta legado
        out = _sclient(host, port, sni, ["-showcerts", "-cipher", legacy])
        res["certificates_pem"] = res["certificates_pem"] or PEM_RE.findall(out)

    # 2) Versões de protocolo
    res["protocols"] = {}
    for proto, flag in PROTO_FLAGS.items():
        extra = [flag] + (["-cipher", legacy] if proto != "TLSv1.3" else [])
        res["protocols"][proto] = parse_handshake(_sclient(host, port, sni, extra))["ok"]

    # 3) Transporte de chave RSA (sem forward secrecy) ainda aceito?
    res["rsa_kex_accepted"] = any(
        parse_handshake(_sclient(host, port, sni, [f, "-cipher", "kRSA:@SECLEVEL=0"]))["ok"]
        for p, f in PROTO_FLAGS.items() if p != "TLSv1.3" and res["protocols"].get(p))

    # 4) Grupos de troca de chaves no TLS 1.3 (clássicos e híbridos PQ)
    res["client_pq_capable"] = client_supports_pq()
    res["groups"] = {}
    if res["protocols"].get("TLSv1.3"):
        for g in catalog.CLASSIC_TLS_GROUPS_TO_PROBE + catalog.PQ_TLS_GROUPS_TO_PROBE:
            if g in catalog.PQ_TLS_GROUPS_TO_PROBE and not res["client_pq_capable"]:
                res["groups"][g] = None  # cliente não consegue testar
                continue
            hs = parse_handshake(_sclient(host, port, sni, ["-tls1_3", "-groups", g]))
            res["groups"][g] = hs["ok"]
    elif res["protocols"].get("TLSv1.2"):
        for g in catalog.CLASSIC_TLS_GROUPS_TO_PROBE:
            hs = parse_handshake(_sclient(host, port, sni, ["-tls1_2", "-curves", g]))
            res["groups"][g] = hs["ok"] and hs["group"] not in (None, "RSA-key-transport")

    # 5) O que um cliente legado (sem PQ) consegue? (risco de downgrade / compatibilidade)
    if res["protocols"].get("TLSv1.3"):
        res["classic_client_tls13"] = parse_handshake(
            _sclient(host, port, sni, ["-tls1_3", "-groups", "X25519:secp256r1:secp384r1"]))["ok"]
    return res

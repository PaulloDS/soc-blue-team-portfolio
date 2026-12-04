"""Inventário de certificados X.509 e arquivos de chave.

Usa `cryptography` para metadados (sujeito, emissor, validade) e o `openssl x509 -text`
(OPENSSL_BIN) para algoritmos — assim certificados ML-DSA também são reconhecidos
mesmo que a versão da biblioteca Python ainda não os suporte.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from . import catalog

OPENSSL_BIN = os.environ.get("OPENSSL_BIN", "openssl")


def _openssl_text(pem: str, kind: str = "x509") -> str:
    try:
        return subprocess.run([OPENSSL_BIN, kind, "-noout", "-text"], input=pem,
                              capture_output=True, text=True, timeout=10).stdout
    except Exception:  # noqa: BLE001
        return ""


def _key_from_text(txt: str) -> tuple[str, int | None, str | None]:
    alg = re.search(r"Public Key Algorithm:\s*(\S+)", txt)
    alg = alg.group(1) if alg else "?"
    bits = re.search(r"Public-Key:\s*\((\d+) bit", txt)
    curve = re.search(r"NIST CURVE:\s*(\S+)|ASN1 OID:\s*(\S+)", txt)
    curve_name = (curve.group(1) or curve.group(2)) if curve else None
    a = alg.lower()
    if a == "rsaencryption":
        return "RSA", int(bits.group(1)) if bits else None, None
    if a == "id-ecpublickey":
        name = {"P-256": "secp256r1", "P-384": "secp384r1", "prime256v1": "secp256r1"}.get(
            curve_name or "", curve_name)
        return "EC", int(bits.group(1)) if bits else None, name
    return alg.upper(), int(bits.group(1)) if bits else None, None


def parse_cert(pem: str, source: str = "") -> dict:
    c = x509.load_pem_x509_certificate(pem.encode())
    txt = _openssl_text(pem)
    sig_m = re.search(r"Signature Algorithm:\s*(\S+)", txt)
    sig = sig_m.group(1) if sig_m else ""
    try:
        pk = c.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            ktype, bits, curve = "RSA", pk.key_size, None
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            ktype, bits, curve = "EC", pk.curve.key_size, pk.curve.name
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            ktype, bits, curve = "ED25519", 256, None
        else:
            raise TypeError
        if not sig:
            sig = c.signature_algorithm_oid._name  # noqa: SLF001
    except Exception:  # noqa: BLE001 — ex.: ML-DSA em versões antigas da lib
        ktype, bits, curve = _key_from_text(txt)
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        bc = False
    nb = c.not_valid_before_utc
    na = c.not_valid_after_utc
    now = dt.datetime.now(dt.timezone.utc)
    key = catalog.pubkey_info(ktype, bits, curve)
    return {
        "source": source,
        "subject": c.subject.rfc4514_string(),
        "issuer": c.issuer.rfc4514_string(),
        "self_signed": c.subject == c.issuer,
        "is_ca": bc,
        "serial": format(c.serial_number, "x"),
        "not_before": nb.date().isoformat(),
        "not_after": na.date().isoformat(),
        "validity_days": (na - nb).days,
        "expired": na < now,
        "expires_year": na.year,
        "key_type": ktype, "key_bits": bits, "key_curve": curve,
        "key": key,
        "signature_algorithm": sig,
        "signature": catalog.sigalg_info(sig),
        "sha256": hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def parse_key_file(path: Path) -> dict | None:
    """Identifica chaves PEM soltas no filesystem/repositório (sem expor o conteúdo)."""
    data = path.read_bytes()
    is_priv = b"PRIVATE KEY" in data
    try:
        k = (serialization.load_pem_private_key(data, None) if is_priv
             else serialization.load_pem_public_key(data))
        if isinstance(k, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
            ktype, bits, curve = "RSA", k.key_size, None
        elif isinstance(k, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
            ktype, bits, curve = "EC", k.curve.key_size, k.curve.name
        else:
            ktype, bits, curve = type(k).__name__, None, None
    except Exception:  # noqa: BLE001
        txt = _openssl_text(data.decode(errors="ignore"), "pkey")
        ktype, bits, curve = _key_from_text(txt)
    return {"path": str(path), "private": is_priv, "key_type": ktype, "key_bits": bits,
            "key_curve": curve, "key": catalog.pubkey_info(ktype, bits, curve)}


def scan_tree(root: Path) -> dict:
    """Varre um diretório por certificados e chaves PEM."""
    certs, keys, seen = [], [], set()
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.stat().st_size > 200_000:
            continue
        try:
            head = p.read_bytes()[:4096]
        except OSError:
            continue
        rel = str(p.relative_to(root.parent)) if root.parent in p.parents else str(p)
        if b"BEGIN CERTIFICATE" in head:
            for pem in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
                                  p.read_text(errors="ignore"), re.S):
                c = parse_cert(pem, source=f"file:{rel}")
                if c["sha256"] in seen:  # mesma cert em .crt e .chain.crt
                    continue
                seen.add(c["sha256"])
                certs.append(c)
        elif b"BEGIN" in head and b"KEY" in head:
            k = parse_key_file(p)
            if k:
                k["path"] = rel
                keys.append(k)
    return {"certificates": certs, "keys": keys}

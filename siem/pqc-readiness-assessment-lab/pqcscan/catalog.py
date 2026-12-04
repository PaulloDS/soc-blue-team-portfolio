"""Base de conhecimento de algoritmos: classificação clássica e pós-quântica.

Cada algoritmo/grupo/cifra recebe:
  family    : RSA | ECC | DH | ML-KEM | ML-DSA | SLH-DSA | HYBRID | SYMMETRIC | HASH | NTRU
  quantum   : "shor"      → quebrado por um computador quântico criptograficamente relevante (CRQC)
              "grover"    → segurança reduzida (~metade dos bits); mitigável com chaves/hashes maiores
              "resistant" → algoritmo pós-quântico padronizado
              "hybrid"    → clássico + PQ combinados (seguro se QUALQUER um dos dois resistir)
              "n/a"
  classical : "ok" | "weak" | "broken"   (estado da arte HOJE, independente de quântico)

Importante: "shor" NÃO significa vulnerabilidade explorável hoje. Indica exposição
futura e, no caso de troca de chaves, risco de "harvest now, decrypt later" (HNDL).
"""
from __future__ import annotations

import re

# --- Grupos de troca de chaves TLS (IANA TLS Supported Groups) -----------------
TLS_GROUPS = {
    # id  : (nome canônico, família, quantum, clássico)
    23: ("secp256r1", "ECC", "shor", "ok"),
    24: ("secp384r1", "ECC", "shor", "ok"),
    25: ("secp521r1", "ECC", "shor", "ok"),
    29: ("x25519", "ECC", "shor", "ok"),
    30: ("x448", "ECC", "shor", "ok"),
    256: ("ffdhe2048", "DH", "shor", "ok"),
    257: ("ffdhe3072", "DH", "shor", "ok"),
    512: ("MLKEM512", "ML-KEM", "resistant", "ok"),
    513: ("MLKEM768", "ML-KEM", "resistant", "ok"),
    514: ("MLKEM1024", "ML-KEM", "resistant", "ok"),
    4587: ("SecP256r1MLKEM768", "HYBRID", "hybrid", "ok"),
    4588: ("X25519MLKEM768", "HYBRID", "hybrid", "ok"),
    4589: ("SecP384r1MLKEM1024", "HYBRID", "hybrid", "ok"),
    25497: ("X25519Kyber768Draft00", "HYBRID", "hybrid", "weak"),  # pré-padrão, obsoleto
}
GROUP_BY_NAME = {v[0].lower(): (k, *v[1:]) for k, v in TLS_GROUPS.items()}
GROUP_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1",
                 "ecdh": "secp256r1"}

PQ_TLS_GROUPS_TO_PROBE = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
CLASSIC_TLS_GROUPS_TO_PROBE = ["X25519", "secp256r1", "secp384r1"]


def group_info(name_or_id) -> dict:
    """Classifica um grupo TLS pelo nome (como o OpenSSL imprime) ou id IANA."""
    if isinstance(name_or_id, int) or (isinstance(name_or_id, str) and name_or_id.isdigit()):
        gid = int(name_or_id)
        if gid in TLS_GROUPS:
            n, fam, q, c = TLS_GROUPS[gid]
            return {"name": n, "id": gid, "family": fam, "quantum": q, "classical": c}
        return {"name": f"unknown({gid})", "id": gid, "family": "?", "quantum": "?", "classical": "?"}
    key = str(name_or_id).strip().lower()
    key = GROUP_ALIASES.get(key, key)
    if key in GROUP_BY_NAME:
        gid, fam, q, c = GROUP_BY_NAME[key]
        return {"name": TLS_GROUPS[gid][0], "id": gid, "family": fam, "quantum": q, "classical": c}
    return {"name": name_or_id, "id": None, "family": "?", "quantum": "?", "classical": "?"}


# --- Cipher suites TLS ≤ 1.2 (nomenclatura OpenSSL) ------------------------------
def cipher_info(name: str) -> dict:
    """Decompõe uma cipher suite OpenSSL em kex / auth / cifra / MAC e classifica."""
    n = name.upper()
    if n.startswith("TLS_"):  # TLS 1.3: kex/auth são negociados à parte
        kex = "tls13"
    elif n.startswith(("ECDHE-", "TLS_ECDHE")):
        kex = "ECDHE"
    elif n.startswith(("DHE-", "EDH-")):
        kex = "DHE"
    elif n.startswith(("ECDH-",)):
        kex = "ECDH-static"
    else:
        kex = "RSA"  # sem prefixo → transporte de chave RSA (sem forward secrecy)
    bulk = "AES-256" if "AES256" in n or "AES_256" in n else \
           "AES-128" if "AES128" in n or "AES_128" in n else \
           "3DES" if "DES-CBC3" in n or "3DES" in n else \
           "CHACHA20" if "CHACHA20" in n else "RC4" if "RC4" in n else "?"
    mode = "AEAD" if any(x in n for x in ("GCM", "CHACHA20", "CCM")) else "CBC"
    issues = []
    if kex == "RSA":
        issues.append("sem forward secrecy (RSA key transport)")
    if bulk in ("3DES", "RC4"):
        issues.append(f"cifra quebrada/obsoleta ({bulk})")
    if mode == "CBC" and kex != "tls13":
        issues.append("modo CBC (histórico de padding oracles)")
    if n.endswith("-SHA") or n.endswith("_SHA"):
        issues.append("MAC HMAC-SHA1")
    classical = "broken" if bulk in ("3DES", "RC4") else ("weak" if issues else "ok")
    return {"name": name, "kex": kex, "bulk": bulk, "mode": mode,
            "classical": classical, "issues": issues,
            "grover_note": bulk == "AES-128"}


# --- Protocolos ------------------------------------------------------------------
PROTOCOLS = {
    "SSLv3": "broken", "TLSv1": "broken", "TLSv1.0": "broken", "TLSv1.1": "broken",
    "TLSv1.2": "ok", "TLSv1.3": "ok",
}

# --- SSH ---------------------------------------------------------------------------
SSH_KEX = {
    "mlkem768x25519-sha256": ("HYBRID", "hybrid", "ok"),
    "sntrup761x25519-sha512": ("HYBRID", "hybrid", "ok"),
    "sntrup761x25519-sha512@openssh.com": ("HYBRID", "hybrid", "ok"),
    "curve25519-sha256": ("ECC", "shor", "ok"),
    "curve25519-sha256@libssh.org": ("ECC", "shor", "ok"),
    "ecdh-sha2-nistp256": ("ECC", "shor", "ok"),
    "ecdh-sha2-nistp384": ("ECC", "shor", "ok"),
    "ecdh-sha2-nistp521": ("ECC", "shor", "ok"),
    "diffie-hellman-group14-sha256": ("DH", "shor", "ok"),
    "diffie-hellman-group16-sha512": ("DH", "shor", "ok"),
    "diffie-hellman-group18-sha512": ("DH", "shor", "ok"),
    "diffie-hellman-group-exchange-sha256": ("DH", "shor", "ok"),
    "diffie-hellman-group14-sha1": ("DH", "shor", "weak"),
    "diffie-hellman-group-exchange-sha1": ("DH", "shor", "weak"),
    "diffie-hellman-group1-sha1": ("DH", "shor", "broken"),
}
SSH_HOSTKEY = {
    "ssh-rsa": ("RSA", "shor", "weak"),           # assinatura RSA com SHA-1
    "rsa-sha2-256": ("RSA", "shor", "ok"),
    "rsa-sha2-512": ("RSA", "shor", "ok"),
    "ecdsa-sha2-nistp256": ("ECC", "shor", "ok"),
    "ecdsa-sha2-nistp384": ("ECC", "shor", "ok"),
    "ecdsa-sha2-nistp521": ("ECC", "shor", "ok"),
    "ssh-ed25519": ("ECC", "shor", "ok"),
    "ssh-dss": ("DSA", "shor", "broken"),
}


def ssh_kex_info(name: str) -> dict:
    fam, q, c = SSH_KEX.get(name, ("?", "?", "?"))
    return {"name": name, "family": fam, "quantum": q, "classical": c}


def ssh_hostkey_info(name: str) -> dict:
    fam, q, c = SSH_HOSTKEY.get(name, ("?", "?", "?"))
    return {"name": name, "family": fam, "quantum": q, "classical": c}


def ssh_cipher_classical(name: str) -> str:
    if "cbc" in name or name in ("arcfour", "3des-cbc"):
        return "weak"
    return "ok"


# --- Chaves / assinaturas de certificados ---------------------------------------
def pubkey_info(key_type: str, bits: int | None, curve: str | None = None) -> dict:
    """Classifica a chave pública de um certificado / arquivo de chave."""
    kt = (key_type or "").upper()
    if kt.startswith("ML-DSA") or kt.startswith("MLDSA"):
        return {"family": "ML-DSA", "quantum": "resistant", "classical": "ok", "cnsa1": False,
                "label": key_type}
    if kt.startswith("SLH-DSA"):
        return {"family": "SLH-DSA", "quantum": "resistant", "classical": "ok", "cnsa1": False,
                "label": key_type}
    if kt == "RSA":
        classical = "broken" if (bits or 0) < 2048 else "ok"
        return {"family": "RSA", "quantum": "shor", "classical": classical,
                "cnsa1": (bits or 0) >= 3072, "label": f"RSA-{bits}"}
    if kt in ("EC", "ECDSA"):
        c = (curve or "").lower()
        cnsa1 = c in ("secp384r1", "p-384")
        label = {"secp256r1": "ECDSA P-256", "prime256v1": "ECDSA P-256",
                 "secp384r1": "ECDSA P-384", "secp521r1": "ECDSA P-521"}.get(c, f"ECDSA {curve}")
        return {"family": "ECC", "quantum": "shor", "classical": "ok", "cnsa1": cnsa1, "label": label}
    if kt in ("ED25519", "ED448"):
        return {"family": "ECC", "quantum": "shor", "classical": "ok", "cnsa1": False, "label": kt}
    return {"family": "?", "quantum": "?", "classical": "?", "cnsa1": False, "label": key_type}


def sigalg_info(sig: str) -> dict:
    s = (sig or "").lower()
    if "ml-dsa" in s or "mldsa" in s or "id-ml-dsa" in s:
        return {"family": "ML-DSA", "quantum": "resistant", "classical": "ok"}
    if "slh-dsa" in s:
        return {"family": "SLH-DSA", "quantum": "resistant", "classical": "ok"}
    weak_hash = bool(re.search(r"\b(md5|sha1)\b", s.replace("with", " ").replace("-", " ")))
    fam = "RSA" if "rsa" in s else ("ECC" if "ecdsa" in s or "ed25519" in s else "?")
    return {"family": fam, "quantum": "shor" if fam in ("RSA", "ECC") else "?",
            "classical": "broken" if weak_hash else "ok"}


# --- Nível de segurança quântica NIST (usado no CBOM) -----------------------------
NIST_QSL = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "X25519MLKEM768": 3, "SecP256r1MLKEM768": 3, "SecP384r1MLKEM1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "AES-128": 1, "AES-256": 5, "CHACHA20": 5,
}


def nist_qsl(label: str) -> int:
    """0 = sem segurança pós-quântica (RSA/ECC/DH)."""
    for k, v in NIST_QSL.items():
        if k.lower() in label.lower():
            return v
    return 0

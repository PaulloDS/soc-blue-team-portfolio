"""Scanner de dependências criptográficas em código-fonte e configuração.

Abordagem simples e auditável: regras regex por linguagem, cada uma rotulada com o
primitivo, o USO (troca de chaves/cifragem vs assinatura vs hash) e a ameaça quântica.
O uso importa: RSA/ECDH protegendo dados em repouso ou em trânsito → risco HNDL;
RSA/ECDSA só assinando → risco de autenticação, sem efeito retroativo.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: str
    primitive: str
    family: str
    usage: str        # key-establishment | encryption | signature | hash | symmetric | protocol
    quantum: str      # shor | grover | none
    classical: str    # ok | weak | broken
    exts: tuple = (".py", ".js", ".ts", ".java", ".go", ".yaml", ".yml", ".json", ".conf", ".cfg")


RULES = [
    Rule("PY-RSA-GEN", r"rsa\.generate_private_key\(", "RSA keygen", "RSA", "encryption", "shor", "ok", (".py",)),
    Rule("PY-RSA-OAEP", r"padding\.OAEP\(", "RSA-OAEP (key wrapping)", "RSA", "encryption", "shor", "ok", (".py",)),
    Rule("PY-ECDH", r"ec\.ECDH\(\)", "ECDH key agreement", "ECC", "key-establishment", "shor", "ok", (".py",)),
    Rule("PY-EC-GEN", r"ec\.generate_private_key\(ec\.(SECP\w+)", "EC keygen", "ECC", "key-establishment", "shor", "ok", (".py",)),
    Rule("PY-JWT-RS", r"algorithm\s*=\s*[\"'](RS|PS|ES)(256|384|512)[\"']", "JWT RSA/ECDSA signature", "RSA/ECC", "signature", "shor", "ok", (".py",)),
    Rule("PY-AES128", r"generate_key\(bit_length=128\)", "AES-128", "AES", "symmetric", "grover", "ok", (".py",)),
    Rule("PY-MD5", r"hashlib\.md5\(", "MD5", "HASH", "hash", "none", "broken", (".py",)),
    Rule("PY-SHA1", r"hashlib\.sha1\(", "SHA-1", "HASH", "hash", "none", "broken", (".py",)),
    Rule("JS-RSA-GEN", r"generateKeyPairSync\(\s*['\"]rsa['\"]", "RSA keygen", "RSA", "signature", "shor", "ok", (".js", ".ts")),
    Rule("JS-EC-GEN", r"generateKeyPairSync\(\s*['\"](ec|x25519)['\"]", "EC keygen", "ECC", "key-establishment", "shor", "ok", (".js", ".ts")),
    Rule("JS-SIGN-SHA1", r"createSign\(\s*['\"]RSA-SHA1['\"]", "RSA-SHA1 signature", "RSA", "signature", "shor", "broken", (".js", ".ts")),
    Rule("JS-SIGN", r"createSign\(\s*['\"](RSA-)?SHA(256|384|512)['\"]", "RSA/ECDSA signature", "RSA/ECC", "signature", "shor", "ok", (".js", ".ts")),
    Rule("JS-HASH-WEAK", r"createHash\(\s*['\"](md5|sha1)['\"]", "MD5/SHA-1", "HASH", "hash", "none", "broken", (".js", ".ts")),
    Rule("JAVA-RSA", r"KeyPairGenerator\.getInstance\(\s*\"RSA\"", "RSA keygen", "RSA", "encryption", "shor", "ok", (".java",)),
    Rule("JAVA-EC", r"KeyPairGenerator\.getInstance\(\s*\"EC\"", "EC keygen", "ECC", "signature", "shor", "ok", (".java",)),
    Rule("CFG-JWT-ALG", r"jwt_alg\w*\s*[:=]\s*[\"']?(RS|PS|ES)(256|384|512)", "JWT alg em config", "RSA/ECC", "signature", "shor", "ok", (".yaml", ".yml", ".json", ".conf", ".cfg")),
    Rule("CFG-RSA-KEK", r"RSA-OAEP|kek_algorithm\s*:\s*RSA", "RSA key-wrapping em config", "RSA", "encryption", "shor", "ok", (".yaml", ".yml", ".json")),
    Rule("CFG-TLS-OLD", r"min_version\s*[:=]\s*[\"']?(TLSv1(\.0|\.1)?|SSLv3)[\"']?\s*$", "TLS mínimo legado", "TLS", "protocol", "none", "broken", (".yaml", ".yml", ".json", ".conf", ".cfg")),
    Rule("CFG-AES128", r"data_key_bits\s*:\s*128", "AES-128 em config", "AES", "symmetric", "grover", "ok", (".yaml", ".yml")),
]
_COMPILED = [(r, re.compile(r.pattern, re.M)) for r in RULES]
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}


def scan(root: Path) -> list[dict]:
    hits = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        for rule, rx in _COMPILED:
            if p.suffix not in rule.exts:
                continue
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    hits.append({
                        "rule": rule.id, "file": str(p.relative_to(root)), "line": i,
                        "snippet": line.strip()[:120], "primitive": rule.primitive,
                        "family": rule.family, "usage": rule.usage,
                        "quantum": rule.quantum, "classical": rule.classical,
                    })
    return hits

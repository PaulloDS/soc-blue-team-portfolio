"""Sonda SSH: lê o SSH_MSG_KEXINIT do servidor (RFC 4253 §7.1) sem autenticar.

O KEXINIT lista, em ordem de preferência, os algoritmos de troca de chaves, host key,
cifras e MACs que o servidor aceita — exatamente o inventário que precisamos.
"""
from __future__ import annotations

import shutil
import socket
import struct
import subprocess

from . import catalog

FIELDS = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
          "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexão encerrada")
        buf += chunk
    return buf


def parse_kexinit(payload: bytes) -> dict:
    if payload[0] != 20:
        raise ValueError(f"esperado SSH_MSG_KEXINIT (20), recebido {payload[0]}")
    off = 1 + 16  # tipo + cookie
    out = {}
    for f in FIELDS:
        (ln,) = struct.unpack(">I", payload[off:off + 4])
        off += 4
        out[f] = [x for x in payload[off:off + ln].decode().split(",") if x]
        off += ln
    return out


def read_kexinit(host: str, port: int, timeout: float = 6.0) -> dict:
    with socket.create_connection((host, port), timeout=timeout) as s:
        banner = b""
        while not banner.endswith(b"\n"):
            banner += _recv_exact(s, 1)
        s.sendall(b"SSH-2.0-pqcscan_1.0\r\n")
        (plen,) = struct.unpack(">I", _recv_exact(s, 4))
        pkt = _recv_exact(s, plen)
        pad = pkt[0]
        payload = pkt[1:plen - pad]
        res = parse_kexinit(payload)
        res["banner"] = banner.decode(errors="replace").strip()
        return res


def hostkeys(host: str, port: int) -> list[dict]:
    """Coleta host keys via ssh-keyscan + ssh-keygen -l (tipo e tamanho)."""
    if not shutil.which("ssh-keyscan"):
        return []
    keys = []
    for t in ("rsa", "ecdsa", "ed25519"):
        try:
            ks = subprocess.run(["ssh-keyscan", "-T", "5", "-p", str(port), "-t", t, host],
                                capture_output=True, text=True, timeout=15).stdout
            for line in ks.splitlines():
                if not line or line.startswith("#"):
                    continue
                fp = subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=line,
                                    capture_output=True, text=True, timeout=10).stdout.strip()
                # "2048 SHA256:abc... [127.0.0.1]:2222 (RSA)"
                parts = fp.split()
                if len(parts) >= 3:
                    keys.append({"type": parts[-1].strip("()"), "bits": int(parts[0]),
                                 "fingerprint": parts[1]})
        except Exception:  # noqa: BLE001
            continue
    return keys


def probe(host: str, port: int) -> dict:
    kx = read_kexinit(host, port)
    return {
        "host": host, "port": port, "banner": kx["banner"],
        "kex": [catalog.ssh_kex_info(k) for k in kx["kex"] if not k.startswith(("ext-info", "kex-strict"))],
        "hostkey_algs": [catalog.ssh_hostkey_info(k) for k in kx["hostkey"]],
        "ciphers": [{"name": c, "classical": catalog.ssh_cipher_classical(c)} for c in kx["enc_s2c"]],
        "macs": kx["mac_s2c"],
        "hostkeys": hostkeys(host, port),
    }

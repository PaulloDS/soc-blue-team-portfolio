"""Etapa 1 — DISCOVERY: monta o inventário criptográfico (inventory.json)."""
from __future__ import annotations

import datetime as dt
import json
import platform
import socket
import subprocess
from pathlib import Path

import yaml

from . import certs, code_scan, external, ssh_probe, tls_probe


def load_assets(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def _reachable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _openssl_version() -> str:
    try:
        return subprocess.run([tls_probe.OPENSSL_BIN, "version"], capture_output=True,
                              text=True, timeout=5).stdout.strip()
    except Exception:  # noqa: BLE001
        return "?"


def run(assets_file: Path, scenario: str, repo_root: Path, raw_dir: Path | None = None,
        log=print) -> dict:
    reg = load_assets(assets_file)
    inv = {
        "scenario": scenario,
        "organization": reg.get("organization"),
        "crqc_horizon_years": reg.get("crqc_horizon_years", 10),
        "collected_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "collector": {"host": platform.node(), "os": platform.platform(),
                      "openssl_client": _openssl_version(),
                      "client_pq_capable": tls_probe.client_supports_pq()},
        "assets": [],
        "external": {},
    }
    for a in reg["assets"]:
        rec = {k: v for k, v in a.items()}
        t = a["type"]
        if t in ("tls", "ssh"):
            if not _reachable(a["host"], a["port"]):
                if a.get("optional"):
                    log(f"  - {a['id']}: ausente neste cenário (opcional), ignorado")
                    continue
                rec["status"] = "unreachable"
                inv["assets"].append(rec)
                log(f"  ! {a['id']}: inacessível")
                continue
        if t == "tls":
            log(f"  > TLS   {a['id']:<18} {a['host']}:{a['port']}")
            p = tls_probe.probe(a["host"], a["port"], a.get("sni"))
            chain = [certs.parse_cert(pem, source=f"tls:{a['id']}") for pem in p.pop("certificates_pem")]
            rec.update({"status": "ok", "tls": p, "certificates": chain})
        elif t == "ssh":
            log(f"  > SSH   {a['id']:<18} {a['host']}:{a['port']}")
            rec.update({"status": "ok", "ssh": ssh_probe.probe(a["host"], a["port"])})
        elif t == "code":
            root = repo_root / a["path"]
            log(f"  > CODE  {a['id']:<18} {a['path']}")
            rec.update({"status": "ok", "code_hits": code_scan.scan(root),
                        **certs.scan_tree(root)})
        elif t == "files":
            path = a["remediated_path"] if scenario == "remediated" and a.get("remediated_path") else a["path"]
            root = repo_root / path
            log(f"  > FILES {a['id']:<18} {path}")
            rec.update({"status": "ok", "scanned_path": path, **certs.scan_tree(root)})
        inv["assets"].append(rec)

    # Evidências externas (geradas por scripts/run_discovery.sh)
    if raw_dir and raw_dir.exists():
        nm = raw_dir / "nmap.xml"
        if nm.exists():
            inv["external"]["nmap"] = external.parse_nmap(nm)
            log("  + nmap.xml ingerido")
        ts = {}
        for f in sorted(raw_dir.glob("testssl-*.json")):
            ts[f.stem.replace("testssl-", "")] = external.parse_testssl(f)
        if ts:
            inv["external"]["testssl"] = ts
            log(f"  + testssl.sh: {len(ts)} relatórios ingeridos")
        pc = raw_dir / "handshakes.pcapng"
        if pc.exists():
            ports = [a["port"] for a in reg["assets"] if a["type"] == "tls"]
            inv["external"]["pcap"] = external.parse_pcap(pc, ports)
            log("  + handshakes.pcapng ingerido (tshark)")
    return inv


def save(inv: dict, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(inv, indent=2, ensure_ascii=False, default=str))

"""Ingestão das evidências das ferramentas externas: Nmap (XML), testssl.sh (JSON)
e Wireshark/tshark (pcap). Os resultados entram no inventário como corroboração
independente da sonda própria (duas fontes > uma fonte).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from . import catalog


# ------------------------------------------------------------------ Nmap
def _table_to_obj(t: ET.Element):
    """Converte <table>/<elem> do NSE em dict/list Python."""
    elems = {e.get("key"): e.text for e in t.findall("elem") if e.get("key")}
    anon_elems = [e.text for e in t.findall("elem") if not e.get("key")]
    tables = t.findall("table")
    if tables and all(x.get("key") is None for x in tables):
        return [_table_to_obj(x) for x in tables] + anon_elems
    out = dict(elems)
    for x in tables:
        out[x.get("key")] = _table_to_obj(x)
    if anon_elems and not out:
        return anon_elems
    return out


def parse_nmap(xml_path: Path) -> dict:
    root = ET.parse(xml_path).getroot()
    ports = {}
    for port in root.iter("port"):
        if port.find("state").get("state") != "open":
            continue
        pid = int(port.get("portid"))
        svc = port.find("service")
        entry = {"service": svc.get("name") if svc is not None else None,
                 "product": " ".join(filter(None, [svc.get("product"), svc.get("version")])) if svc is not None else None,
                 "scripts": {}}
        for sc in port.findall("script"):
            sid = sc.get("id")
            if sid == "ssl-enum-ciphers":
                protos = {}
                for t in sc.findall("table"):
                    obj = _table_to_obj(t)
                    protos[t.get("key")] = {
                        "ciphers": [{"name": c.get("name"), "kex_info": c.get("kex_info"),
                                     "strength": c.get("strength")} for c in obj.get("ciphers", [])
                                    if isinstance(c, dict)],
                        "warnings": obj.get("warnings", []) if isinstance(obj.get("warnings"), list) else [],
                    }
                least = sc.find("elem[@key='least strength']")
                entry["scripts"][sid] = {"protocols": protos,
                                         "least_strength": least.text if least is not None else None,
                                         "raw": sc.get("output", "").strip()[:2000]}
            elif sid == "ssh2-enum-algos":
                entry["scripts"][sid] = {t.get("key"): _table_to_obj(t) for t in sc.findall("table")}
            else:
                entry["scripts"][sid] = sc.get("output", "").strip()[:1500]
        ports[pid] = entry
    args = re.sub(r"\S*/results/", "results/", root.get("args") or "")
    return {"tool": "nmap", "args": args, "version": root.get("version"), "ports": ports}


# ------------------------------------------------------------------ testssl.sh
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "WARN", "INFO", "OK", "DEBUG"]


def parse_testssl(json_path: Path) -> dict:
    data = json.loads(json_path.read_text())
    items = data.get("scanResult", [{}])[0] if isinstance(data, dict) else data
    if isinstance(items, dict):  # formato --jsonfile-pretty
        flat = []
        for k, v in items.items():
            if isinstance(v, list):
                flat += [x for x in v if isinstance(x, dict)]
        items = flat
    counts = {s: 0 for s in SEV_ORDER}
    notable, groups, artifacts = [], [], []
    for it in items:
        sev = it.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
        fid = it.get("id", "")
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") and not it.get("finding", "").strip():
            # severidade sem texto = a sonda da ferramenta falhou (artefato), não um achado
            artifacts.append({"id": fid, "severity": sev})
            counts[sev] -= 1
        elif sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            notable.append({"id": fid, "severity": sev, "finding": it.get("finding", "")[:200]})
        if any(x in fid.lower() for x in ("group", "curves", "kem")):
            groups.append({"id": fid, "finding": it.get("finding", "")[:300]})
    notable.sort(key=lambda x: SEV_ORDER.index(x["severity"]))
    return {"tool": "testssl.sh", "counts": counts, "notable": notable, "groups": groups,
            "artifacts": artifacts}


# ------------------------------------------------------------------ Wireshark / tshark
TSHARK_FIELDS = ["frame.number", "tcp.srcport", "tcp.dstport", "tls.handshake.type",
                 "tls.handshake.length", "tls.handshake.extensions.supported_version",
                 "tls.handshake.extensions_key_share_group", "tls.handshake.ciphersuite",
                 "tls.handshake.version"]


def parse_pcap(pcap: Path, ports: list[int]) -> dict:
    """Inventário PASSIVO: o que realmente foi negociado na rede (ClientHello/ServerHello)."""
    if not shutil.which("tshark"):
        return {"tool": "tshark", "error": "tshark não encontrado"}
    pf = " or ".join(f"tcp.port=={p}" for p in ports)
    cmd = ["tshark", "-r", str(pcap), "-Y", f"(tls.handshake.type == 1 or tls.handshake.type == 2) and ({pf})",
           "-T", "fields", "-E", "separator=|", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in TSHARK_FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    flows: dict[int, dict] = {}
    for line in out.splitlines():
        v = dict(zip(TSHARK_FIELDS, line.split("|")))
        htypes = v["tls.handshake.type"].split(",")
        sport, dport = int(v["tcp.srcport"]), int(v["tcp.dstport"])
        server_port = dport if "1" in htypes else sport
        f = flows.setdefault(server_port, {"client_hellos": 0, "server_hellos": [],
                                           "max_client_hello_bytes": 0, "client_profiles": []})
        if "1" in htypes:
            f["client_hellos"] += 1
            try:
                size = int(v["tls.handshake.length"].split(",")[0])
            except ValueError:
                size = 0
            f["max_client_hello_bytes"] = max(f["max_client_hello_bytes"], size)
            offered = [catalog.group_info(int(x, 0))["name"]
                       for x in v["tls.handshake.extensions_key_share_group"].split(",") if x]
            prof = {"client_hello_bytes": size, "key_shares_offered": offered}
            if prof not in f["client_profiles"]:
                f["client_profiles"].append(prof)
        if "2" in htypes:
            sv = [x for x in v["tls.handshake.extensions.supported_version"].split(",") if x]
            grp = [x for x in v["tls.handshake.extensions_key_share_group"].split(",") if x]
            ver = sv[0] if sv else v["tls.handshake.version"].split(",")[0]
            ver_name = {"0x0304": "TLSv1.3", "0x0303": "TLSv1.2", "0x0302": "TLSv1.1",
                        "0x0301": "TLSv1"}.get(ver, ver)
            g = catalog.group_info(int(grp[0], 0)) if grp else None
            cs = v["tls.handshake.ciphersuite"].split(",")[0]
            f["server_hellos"].append({"version": ver_name, "group": g["name"] if g else None,
                                       "group_quantum": g["quantum"] if g else None,
                                       "ciphersuite": cs})
    # resumo por porta
    for f in flows.values():
        seen = {(s["version"], s["group"]) for s in f["server_hellos"]}
        f["negotiated"] = sorted([{"version": a, "group": b} for a, b in seen],
                                 key=lambda x: (x["version"] or "", x["group"] or ""))
        f["server_hellos"] = len(f["server_hellos"])
    return {"tool": "tshark", "file": pcap.name, "flows": flows}

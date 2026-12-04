"""Etapa 3 — VALIDAÇÃO: compara baseline × remediado com verificações objetivas.

Cada verificação vira PASSA / FALHA / EXCEÇÃO (sistema travado com exceção formal).
A evidência vem sempre de uma NOVA varredura — nunca da intenção da configuração.
"""
from __future__ import annotations

from . import catalog


def _tls_checks(a: dict) -> dict:
    p = a["tls"]
    leaf = (a.get("certificates") or [{}])[0]
    dg = catalog.group_info(p["default"]["group"]) if p["default"].get("group") else {}
    k = leaf.get("key", {})
    return {
        "TLS 1.0/1.1 desabilitados": not (p["protocols"].get("TLSv1") or p["protocols"].get("TLSv1.1")),
        "Sem troca de chave RSA estática": not p.get("rsa_kex_accepted"),
        "TLS 1.3 habilitado": bool(p["protocols"].get("TLSv1.3")),
        "Grupo híbrido PQ negociado por padrão": dg.get("quantum") == "hybrid",
        "Certificado ≥ CNSA 1.0 interino ou PQ": bool(k.get("cnsa1") or k.get("quantum") == "resistant"),
        "Assinatura do certificado sem SHA-1/MD5": leaf.get("signature", {}).get("classical") == "ok",
    }


def _ssh_checks(a: dict) -> dict:
    s = a["ssh"]
    kex = [k for k in s["kex"]]
    return {
        "Sem KEX com SHA-1": not any(k["classical"] != "ok" for k in kex),
        "KEX híbrido PQ preferido": bool(kex) and kex[0]["quantum"] == "hybrid",
        "Sem ssh-rsa / CBC / hmac-sha1": not (
            any(h["classical"] != "ok" for h in s["hostkey_algs"]) or
            any(c["classical"] != "ok" for c in s["ciphers"]) or
            any(m in ("hmac-sha1", "hmac-md5") for m in s["macs"])),
    }


PQ_DEPENDENT = {"TLS 1.3 habilitado", "Grupo híbrido PQ negociado por padrão"}


def compare(inv_b: dict, inv_r: dict, ass_b: dict, ass_r: dict) -> dict:
    rows = []
    rmap = {a["id"]: a for a in inv_r["assets"] if a.get("status") == "ok"}
    for a in inv_b["assets"]:
        if a.get("status") != "ok" or a["type"] not in ("tls", "ssh") or a["id"] not in rmap:
            continue
        fn = _tls_checks if a["type"] == "tls" else _ssh_checks
        before, after = fn(a), fn(rmap[a["id"]])
        for check in before:
            res = "PASSA" if after[check] else "FALHA"
            if not after[check] and not a.get("upgradeable", True) and check in PQ_DEPENDENT:
                res = "EXCEÇÃO"
            rows.append({"asset": a["id"], "check": check, "before": before[check],
                         "after": after[check], "result": res})
    new_assets = [a["id"] for a in inv_r["assets"]
                  if a.get("status") == "ok" and a["id"] not in {x["id"] for x in inv_b["assets"] if x.get("status") == "ok"}]
    sb, sr = ass_b["summary"], ass_r["summary"]
    residual = [f for f in ass_r["findings"] if f["level"] in ("Crítico", "Alto")]
    by_asset = []
    rb = {x["id"]: x for x in ass_b["assets"]}
    for x in ass_r["assets"]:
        b = rb.get(x["id"], {})
        by_asset.append({"id": x["id"], "score_before": b.get("total_score"), "score_after": x["total_score"],
                         "readiness_before": b.get("readiness"), "readiness_after": x["readiness"],
                         "level_before": b.get("readiness_level"), "level_after": x["readiness_level"]})
    return {
        "checks": rows,
        "passed": sum(r["result"] == "PASSA" for r in rows),
        "failed": sum(r["result"] == "FALHA" for r in rows),
        "exceptions": sum(r["result"] == "EXCEÇÃO" for r in rows),
        "new_assets": new_assets,
        "score_before": sb["total_score"], "score_after": sr["total_score"],
        "reduction_pct": round(100 * (1 - sr["total_score"] / sb["total_score"]), 1) if sb["total_score"] else 0,
        "by_level_before": sb["by_level"], "by_level_after": sr["by_level"],
        "residual_high": residual, "by_asset": by_asset,
    }

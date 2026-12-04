"""CBOM — Cryptography Bill of Materials no formato CycloneDX 1.6.

O CBOM é o entregável "máquina-legível" do inventário: lista protocolos, algoritmos,
certificados e material de chave, com o nível de segurança quântica NIST de cada item
(0 = nenhum). Pode ser importado em ferramentas de gestão de vulnerabilidades/SBOM.
"""
from __future__ import annotations

import datetime as dt
import uuid

from . import catalog

PRIMITIVE = {"RSA": "pke", "ECC": "signature", "DH": "key-agree", "ML-KEM": "kem",
             "ML-DSA": "signature", "HYBRID": "kem", "AES": "ae", "HASH": "hash"}


class CBOM:
    def __init__(self, inv: dict):
        self.inv = inv
        self.components: dict[str, dict] = {}
        self.deps: dict[str, set] = {}

    def _algo(self, name: str, family: str, primitive: str | None = None, usage: str | None = None) -> str:
        ref = f"crypto/algorithm/{name}"
        if ref not in self.components:
            props = {"primitive": primitive or PRIMITIVE.get(family, "other"),
                     "nistQuantumSecurityLevel": catalog.nist_qsl(name)}
            if usage:
                props["cryptoFunctions"] = [usage]
            self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                    "cryptoProperties": {"assetType": "algorithm",
                                                         "algorithmProperties": props}}
        return ref

    def _link(self, parent: str, child: str):
        self.deps.setdefault(parent, set()).add(child)

    def _cert(self, c: dict, parent: str) -> str:
        ref = f"crypto/certificate/{c['sha256'][:16]}"
        kref = self._algo(c["key"]["label"], c["key"]["family"], usage="sign")
        sref = self._algo(c["signature_algorithm"] or "?", c["signature"]["family"], "signature", "sign")
        self.components.setdefault(ref, {
            "type": "cryptographic-asset", "bom-ref": ref, "name": c["subject"],
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": c["subject"], "issuerName": c["issuer"],
                "notValidBefore": c["not_before"], "notValidAfter": c["not_after"],
                "signatureAlgorithmRef": sref, "subjectPublicKeyRef": kref,
                "certificateFormat": "X.509", "certificateExtension": "crt"}},
            "properties": [{"name": "pqc:is_ca", "value": str(c["is_ca"]).lower()},
                           {"name": "pqc:quantum", "value": c["key"]["quantum"]}]})
        self._link(parent, ref)
        self._link(ref, kref)
        self._link(ref, sref)
        return ref

    def build(self) -> dict:
        for a in self.inv["assets"]:
            if a.get("status") != "ok":
                continue
            aref = f"asset/{a['id']}"
            self.components[aref] = {"type": "application" if a["type"] == "code" else "data" if a["type"] == "files" else "device",
                                     "bom-ref": aref, "name": a.get("name", a["id"]),
                                     "properties": [{"name": "pqc:owner", "value": a.get("owner", "")},
                                                    {"name": "pqc:criticality", "value": str(a.get("criticality"))}]}
            if a["type"] == "tls":
                p = a["tls"]
                protos = [k for k, v in p["protocols"].items() if v]
                for proto in protos:
                    pref = f"crypto/protocol/{a['id']}/{proto}"
                    suites = [p["default"]["cipher"]] if p["default"].get("protocol") == proto and p["default"].get("cipher") else []
                    self.components[pref] = {"type": "cryptographic-asset", "bom-ref": pref, "name": proto,
                                             "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                                                 "type": "tls", "version": proto.replace("TLSv", ""),
                                                 "cipherSuites": [{"name": s} for s in suites]}}}
                    self._link(aref, pref)
                for g, ok in p.get("groups", {}).items():
                    if ok:
                        gi = catalog.group_info(g)
                        self._link(aref, self._algo(gi["name"], gi["family"], "kem" if gi["quantum"] in ("hybrid", "resistant") else "key-agree", "keygen"))
                for c in a.get("certificates", []):
                    self._cert(c, aref)
            elif a["type"] == "ssh":
                for k in a["ssh"]["kex"]:
                    self._link(aref, self._algo(k["name"], k["family"], "kem" if k["quantum"] == "hybrid" else "key-agree", "keygen"))
                for h in a["ssh"].get("hostkeys", []):
                    self._link(aref, self._algo(f"{h['type']}-{h['bits']}", "ECC" if h["type"] != "RSA" else "RSA", "signature", "sign"))
            elif a["type"] in ("code", "files"):
                for h in a.get("code_hits", []):
                    ref = self._algo(h["primitive"], h["family"], None, h["usage"])
                    self._link(aref, ref)
                    comp = self.components[ref]
                    occ = comp.setdefault("evidence", {"occurrences": []})["occurrences"]
                    occ.append({"location": f"{h['file']}#L{h['line']}"})
                for k in a.get("keys", []):
                    kref = f"crypto/key/{a['id']}/{k['path'].split('/')[-1]}"
                    self.components[kref] = {"type": "cryptographic-asset", "bom-ref": kref, "name": k["path"].split("/")[-1],
                                             "cryptoProperties": {"assetType": "related-crypto-material",
                                                                  "relatedCryptoMaterialProperties": {
                                                                      "type": "private-key" if k["private"] else "public-key",
                                                                      "algorithmRef": self._algo(k["key"]["label"], k["key"]["family"]),
                                                                      "size": k["key_bits"]}}}
                    self._link(aref, kref)
                for c in a.get("certificates", []):
                    self._cert(c, aref)
        return {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                         "tools": {"components": [{"type": "application", "name": "pqcscan", "version": "1.0.0"}]},
                         "component": {"type": "application", "bom-ref": "org",
                                       "name": f"{self.inv.get('organization')} — cenário {self.inv['scenario']}"}},
            "components": list(self.components.values()),
            "dependencies": [{"ref": k, "dependsOn": sorted(v)} for k, v in self.deps.items()],
        }


def build(inv: dict) -> dict:
    return CBOM(inv).build()

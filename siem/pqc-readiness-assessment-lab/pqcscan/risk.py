"""Etapa 2 — ASSESSMENT: transforma o inventário em achados classificados e pontuados.

Princípio central: encontrar RSA/ECC NÃO é encontrar uma vulnerabilidade explorável
hoje. Por isso cada achado recebe UMA categoria, e as categorias não se misturam:

  CLASSICO  Risco clássico atual   — explorável/indesejável hoje (TLS 1.0, SHA-1, RSA-1024…)
  HNDL      Exposição quântica de confidencialidade — "harvest now, decrypt later":
            tráfego/dados coletados hoje podem ser decifrados quando existir um CRQC
  AUTH      Exposição quântica de autenticação — assinaturas RSA/ECDSA. Sem efeito
            retroativo: só vira risco depois que um CRQC existir (prioridade a raízes longas)
  AGIL      Agilidade criptográfica / dívida de migração (pré-requisitos ausentes)
  OK        Mitigado — controle pós-quântico presente (informativo, sem pontuação)

Pontuação: Risco = Probabilidade (1–5) × Impacto (1–5).
Para HNDL a probabilidade vem da desigualdade de Mosca:  X + Y > Z  →  exposição,
onde X = vida útil do sigilo do dado, Y = tempo de migração, Z = horizonte de CRQC
(premissa de cenário configurável em assets.yml — não é previsão).
"""
from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict

from . import catalog

CATEGORIES = {
    "CLASSICO": "Risco clássico atual",
    "HNDL": "Exposição quântica — confidencialidade (HNDL)",
    "AUTH": "Exposição quântica — autenticação",
    "AGIL": "Agilidade / dívida de migração",
    "OK": "Mitigado (controle PQ presente)",
}

NSA_ACTIONS = {
    1: "Inventariar o uso de criptografia",
    2: "Migrar serviços para TLS 1.3 com PQ habilitado",
    3: "Estruturar ACs / raízes de confiança pós-quânticas",
    4: "Substituir certificados e reassinar software/firmware",
    5: "Atualizar produtos para habilitar PQC (cobrar fornecedores)",
    6: "Triar sistemas que ainda não podem migrar",
}

HORIZON = {"Imediato": "0–3 meses", "Curto prazo": "3–12 meses", "Médio prazo": "12–36 meses"}


def level(score: int) -> str:
    if score >= 20:
        return "Crítico"
    if score >= 12:
        return "Alto"
    if score >= 6:
        return "Médio"
    if score >= 1:
        return "Baixo"
    return "Info"


def clamp(v: int) -> int:
    return max(1, min(5, int(v)))


def mosca_likelihood(x: float, y: float, z: float) -> int:
    """Probabilidade (1–5) a partir de X+Y frente a Z."""
    s = x + y
    if s >= z:
        return 5
    if s >= 0.75 * z:
        return 4
    if s >= 0.5 * z:
        return 3
    return 2


class Assessor:
    def __init__(self, inv: dict):
        self.inv = inv
        self.z = float(inv.get("crqc_horizon_years", 10))
        self.findings: list[dict] = []
        ext = inv.get("external", {})
        self.nmap_ports = ext.get("nmap", {}).get("ports", {})
        self.pcap_flows = ext.get("pcap", {}).get("flows", {})
        self.testssl = ext.get("testssl", {})
        self.year = dt.date.today().year
        # Certificados de AC já presentes nos ativos de arquivos (evita duplicar achados)
        self.file_cert_hashes = {
            c["sha256"] for a in inv["assets"] if a.get("type") == "files"
            for c in a.get("certificates", [])}
        self.tls_cert_hashes = {
            c["sha256"] for a in inv["assets"] if a.get("type") == "tls"
            for c in a.get("certificates", [])}

    # ------------------------------------------------------------------ util
    def add(self, asset: dict, rule: str, title: str, cat: str, lik: int, imp: int,
            evidence: str, rec: str, nsa: int, horizon: str):
        lik, imp = (0, 0) if cat == "OK" else (clamp(lik), clamp(imp))
        score = lik * imp
        self.findings.append({
            "asset": asset["id"], "asset_name": asset.get("name"), "rule": rule, "title": title,
            "category": cat, "category_label": CATEGORIES[cat],
            "likelihood": lik, "impact": imp, "score": score, "level": level(score),
            "evidence": evidence, "recommendation": rec,
            "nsa_action": nsa, "nsa_action_label": NSA_ACTIONS[nsa],
            "horizon": horizon,
        })

    def hndl_lik(self, a: dict, boost: int = 0) -> int:
        lk = mosca_likelihood(a.get("data_shelf_life_years", 5), a.get("migration_years", 2), self.z)
        if not a.get("internet_facing", False) and a.get("type") in ("tls", "ssh"):
            lk -= 1  # coleta de tráfego interno exige acesso prévio à rede
        return clamp(lk + boost)

    def corroboration(self, port: int) -> str:
        """Evidência independente (Wireshark/tshark e testssl.sh) sobre a troca de chaves."""
        out = []
        fl = self.pcap_flows.get(str(port)) or self.pcap_flows.get(port)
        if fl:
            pq_offer = any(any("MLKEM" in g for g in c["key_shares_offered"]) for c in fl.get("client_profiles", []))
            neg = ", ".join(f"{n['version']}/{n['group'] or 'TLS1.2 ECDHE/RSA'}" for n in fl.get("negotiated", []))
            if pq_offer:
                out.append(f"Captura passiva (tshark): cliente ofereceu X25519MLKEM768 e o servidor respondeu {neg}")
        ts = self.testssl.get(str(port), {})
        for g in ts.get("groups", []):
            if g["id"] == "FS_KEMs":
                out.append(f"testssl.sh FS_KEMs: \"{g['finding']}\"")
        return (" " + ". ".join(out) + ".") if out else ""

    def mosca_txt(self, a: dict) -> str:
        x, y = a.get("data_shelf_life_years", 5), a.get("migration_years", 2)
        return f"Mosca: X={x} + Y={y} = {x + y} anos vs Z={self.z:g} (premissa)"

    # ------------------------------------------------------------------ TLS
    def assess_tls(self, a: dict):
        p, crit = a["tls"], a.get("criticality", 3)
        protos = [k for k, v in p["protocols"].items() if v]
        legacy = [x for x in ("TLSv1", "TLSv1.1") if p["protocols"].get(x)]
        if legacy:
            self.add(a, "T01", f"Protocolos legados habilitados: {', '.join(legacy)}", "CLASSICO",
                     4 if a.get("internet_facing") else 3, crit,
                     f"Handshakes bem-sucedidos com {', '.join(legacy)} (s_client).",
                     "Desabilitar TLS 1.0/1.1; aceitar no mínimo TLS 1.2 (ideal: só TLS 1.3).",
                     2, "Imediato")
        # cifras fracas (via Nmap ssl-enum-ciphers, se disponível)
        nm = self.nmap_ports.get(str(a["port"])) or self.nmap_ports.get(a["port"])
        weak = set()
        if nm and "ssl-enum-ciphers" in nm.get("scripts", {}):
            for proto, d in nm["scripts"]["ssl-enum-ciphers"]["protocols"].items():
                for c in d["ciphers"]:
                    n = c["name"] or ""
                    if "3DES" in n or "RC4" in n or "_CBC_" in n and n.endswith("_SHA"):
                        weak.add(n)
        if weak:
            self.add(a, "T02", f"Cifras fracas/obsoletas aceitas ({len(weak)})", "CLASSICO", 3, crit,
                     "Nmap ssl-enum-ciphers: " + ", ".join(sorted(weak)[:6]),
                     "Restringir a suites AEAD (AES-256-GCM / CHACHA20-POLY1305) com ECDHE.",
                     2, "Imediato")
        if p.get("rsa_kex_accepted"):
            self.add(a, "T03", "Transporte de chave RSA aceito (sem forward secrecy)", "HNDL",
                     self.hndl_lik(a, boost=1), crit,
                     "Handshake com cipher kRSA bem-sucedido: a chave de sessão viaja cifrada com a "
                     "chave RSA do certificado — quem gravar o tráfego e um dia obtiver/quebrar essa "
                     f"chave decifra TODAS as sessões. {self.mosca_txt(a)}.",
                     "Remover suites de troca de chave RSA estática; exigir (EC)DHE já e grupo híbrido PQ em seguida.",
                     2, "Imediato")
        # Troca de chaves pós-quântica
        groups = p.get("groups", {})
        pq = {g: v for g, v in groups.items() if g in catalog.PQ_TLS_GROUPS_TO_PROBE}
        pq_ok = [g for g, v in pq.items() if v]
        default_group = (p.get("default") or {}).get("group")
        dg = catalog.group_info(default_group) if default_group else {"quantum": "?"}
        if pq_ok:
            if dg.get("quantum") == "hybrid":
                self.add(a, "T06", f"Troca de chaves híbrida PQ negociada por padrão ({default_group})", "OK",
                         0, 0, f"Grupos PQ aceitos: {', '.join(pq_ok)}." + self.corroboration(a["port"]),
                         "Manter. Monitorar adoção pelos clientes e atualizações de biblioteca.", 2, "Imediato")
            else:
                self.add(a, "T08", "PQ suportado, mas não preferido pelo servidor", "AGIL", 3, crit,
                         f"Grupos PQ aceitos ({', '.join(pq_ok)}), porém o padrão negociado foi {default_group}.",
                         "Ordenar os grupos híbridos antes dos clássicos na configuração do servidor.", 2, "Curto prazo")
            if p.get("classic_client_tls13"):
                self.add(a, "T07", "Fallback clássico aceito (perfil de transição)", "AGIL", 2, 2,
                         "Clientes sem ML-KEM ainda negociam X25519/ECDHE — sessões desses clientes seguem expostas a HNDL.",
                         "Medir a fração de clientes legados (logs/telemetria) e definir data de corte do fallback.",
                         2, "Médio prazo")
        else:
            untestable = pq and all(v is None for v in pq.values())
            why = ("cliente de auditoria sem ML-KEM — não verificável" if untestable else
                   "nenhum grupo híbrido aceito" if pq else "TLS 1.3 indisponível — grupos híbridos impossíveis")
            self.add(a, "T04", "Troca de chaves 100% clássica (sem ML-KEM híbrido)", "HNDL",
                     self.hndl_lik(a), crit,
                     f"Grupo negociado: {default_group or 'n/d'} ({why}). {self.mosca_txt(a)}."
                     + self.corroboration(a["port"]),
                     "Habilitar X25519MLKEM768 / SecP384r1MLKEM1024 (OpenSSL ≥ 3.5) em TLS 1.3." if a.get("upgradeable", True)
                     else "Produto não suporta PQ: isolar, encurtar retenção de dados trafegados, terminar TLS "
                          "em proxy PQ e exigir roadmap do fornecedor (sistema na triagem).",
                     2 if a.get("upgradeable", True) else 6, "Curto prazo")
        if not p["protocols"].get("TLSv1.3"):
            self.add(a, "T05", "TLS 1.3 não suportado (pré-requisito para PQ híbrido)", "AGIL",
                     4 if not a.get("upgradeable", True) else 3, crit,
                     f"Protocolos aceitos: {', '.join(protos)}.",
                     "Atualizar a pilha TLS / produto para suportar TLS 1.3." if a.get("upgradeable", True)
                     else "Registrar exceção formal com plano de substituição e controles compensatórios.",
                     5 if a.get("upgradeable", True) else 6, "Curto prazo")
        for c in a.get("certificates", []):
            if c["is_ca"] and c["sha256"] in self.file_cert_hashes:
                continue  # avaliado no ativo da PKI
            self.assess_cert(a, c)

    # ------------------------------------------------------------------ Certificados
    def assess_cert(self, a: dict, c: dict):
        crit = a.get("criticality", 3)
        who = f"{'AC' if c['is_ca'] else 'Certificado'} '{c['subject']}'"
        k, s = c["key"], c["signature"]
        if c["key_type"] == "RSA" and (c["key_bits"] or 0) < 2048:
            self.add(a, "C01", f"Chave RSA-{c['key_bits']} (abaixo do mínimo clássico)", "CLASSICO", 4, crit,
                     f"{who}: {c['key']['label']}.", "Reemitir com ECDSA P-384 ou RSA-3072.", 4, "Imediato")
        if s["classical"] == "broken":
            self.add(a, "C02", f"Assinatura com hash fraco ({c['signature_algorithm']})", "CLASSICO", 3, crit,
                     f"{who}.", "Reemitir com SHA-384 (ou SHA-256 no mínimo).", 4, "Imediato")
        if c["self_signed"] and not c["is_ca"]:
            self.add(a, "C05", "Certificado de servidor autoassinado", "CLASSICO", 2, crit,
                     f"{who}: sem cadeia de confiança verificável (facilita MITM / treina usuários a ignorar alertas).",
                     "Emitir pela AC interna e distribuir a raiz aos clientes.", 4, "Imediato")
        if c["expired"]:
            self.add(a, "C08", "Certificado expirado", "CLASSICO", 3, crit, f"{who}: expirou em {c['not_after']}.",
                     "Renovar e automatizar renovação (ACME / cert-manager).", 4, "Imediato")
        if k["quantum"] == "resistant":
            self.add(a, "C07", f"Autenticação pós-quântica ({k['label']})", "OK", 0, 0, f"{who}.",
                     "Manter como PoC interna; acompanhar suporte de navegadores/HSMs a ML-DSA.", 3, "Médio prazo")
            return
        if k["quantum"] == "shor":
            if c["is_ca"]:
                yrs = c["expires_year"] - self.year
                self.add(a, "C04", f"Raiz/AC quantum-vulnerável de longa validade ({k['label']}, até {c['expires_year']})",
                         "AUTH", 4 if yrs >= self.z else 3 if yrs >= self.z / 2 else 2, 5,
                         f"{who}: válida por mais {yrs} anos (horizonte assumido de CRQC: {self.z:g} anos). "
                         "Quem conseguir forjar a raiz pode emitir certificados para qualquer serviço.",
                         "Planejar raiz de transição (P-384/RSA-3072, validade menor) e raiz PQ (ML-DSA) "
                         "com cerimônia, HSM compatível e cross-sign.", 3, "Médio prazo")
            else:
                self.add(a, "C03", f"Autenticação do serviço depende de {k['label']}", "AUTH",
                         2 if c["validity_days"] > 398 else 1, crit - 1,
                         f"{who}: {c['signature_algorithm']}, validade {c['validity_days']} dias. "
                         "Sem efeito retroativo: o risco só se materializa quando houver CRQC.",
                         "Encurtar validade + automatizar reemissão (agilidade); migrar para ML-DSA quando o "
                         "ecossistema de clientes suportar.", 4, "Médio prazo")
            if not k.get("cnsa1") and k["classical"] == "ok" and c["key_type"] in ("RSA", "EC"):
                self.add(a, "C06", f"{k['label']} abaixo do perfil interino CNSA 1.0 (P-384 / RSA ≥ 3072)", "AGIL",
                         2, max(1, crit - 1), f"{who}.",
                         "Ao reemitir, adotar P-384/SHA-384 ou RSA-3072 como base de transição.", 4, "Curto prazo")

    # ------------------------------------------------------------------ SSH
    def assess_ssh(self, a: dict):
        s, crit = a["ssh"], a.get("criticality", 3)
        kex_names = [k["name"] for k in s["kex"]]
        weak_kex = [k["name"] for k in s["kex"] if k["classical"] in ("weak", "broken")]
        if weak_kex:
            self.add(a, "S01", "KEX SSH com SHA-1 oferecido", "CLASSICO", 3, crit,
                     "KEXINIT: " + ", ".join(weak_kex), "Remover *-sha1 de KexAlgorithms.", 2, "Imediato")
        weak = [h["name"] for h in s["hostkey_algs"] if h["classical"] != "ok"] + \
               [c["name"] for c in s["ciphers"] if c["classical"] != "ok"] + \
               [m for m in s["macs"] if m in ("hmac-sha1", "hmac-md5", "hmac-sha1-96")]
        if weak:
            self.add(a, "S03", "Host key / cifras / MACs legados", "CLASSICO", 2, crit,
                     ", ".join(weak), "Usar ssh-ed25519/ECDSA P-384, cifras AEAD e MACs *-etm SHA-2.", 2, "Imediato")
        hyb = [k["name"] for k in s["kex"] if k["quantum"] == "hybrid"]
        if not hyb:
            self.add(a, "S02", "Nenhum KEX híbrido pós-quântico", "HNDL", self.hndl_lik(a), crit,
                     f"KEX oferecidos: {', '.join(kex_names)}. {self.mosca_txt(a)}.",
                     "Habilitar mlkem768x25519-sha256 (OpenSSH ≥ 9.9) ou sntrup761x25519-sha512 (≥ 9.0) em primeiro lugar.",
                     5, "Curto prazo")
        elif kex_names and kex_names[0] in hyb:
            self.add(a, "S04", f"KEX híbrido PQ preferido ({kex_names[0]})", "OK", 0, 0,
                     f"KEXINIT: {', '.join(kex_names)}.", "Manter; preferir mlkem768x25519-sha256 ao atualizar para OpenSSH ≥ 9.9.",
                     5, "Curto prazo")
        else:
            self.add(a, "S05", "KEX híbrido oferecido mas não preferido", "AGIL", 3, crit,
                     f"Ordem: {', '.join(kex_names)}.", "Colocar o KEX híbrido no topo de KexAlgorithms.", 2, "Imediato")
        types = sorted({f"{k['type']}-{k['bits']}" for k in s.get("hostkeys", [])})
        if types:
            self.add(a, "S06", "Host keys clássicas (assinatura quantum-vulnerável)", "AUTH", 1, crit - 1,
                     "Host keys: " + ", ".join(types) + ". Sem efeito retroativo.",
                     "Acompanhar suporte a assinaturas PQ no OpenSSH; manter rotação de host keys.", 4, "Médio prazo")

    # ------------------------------------------------------------------ Código / arquivos
    def assess_code(self, a: dict):
        crit = a.get("criticality", 3)
        hits = a.get("code_hits", [])
        by = defaultdict(list)
        for h in hits:
            by[(h["usage"], h["quantum"], h["classical"])].append(h)

        def ev(hs):
            return "; ".join(f"{h['file']}:{h['line']} ({h['primitive']})" for h in hs[:6]) + \
                   (f" … +{len(hs) - 6}" if len(hs) > 6 else "")
        enc = [h for h in hits if h["quantum"] == "shor" and h["usage"] in ("encryption", "key-establishment")]
        if enc:
            self.add(a, "K01", "Cifragem/acordo de chaves RSA/ECC protegendo dados de longa retenção", "HNDL",
                     self.hndl_lik(a), crit, f"{ev(enc)}. {self.mosca_txt(a)}.",
                     "Prioridade de migração: trocar key-wrapping RSA-OAEP/ECDH por ML-KEM-768/1024 (FIPS 203), "
                     "idealmente híbrido, e re-embrulhar as DEKs armazenadas.", 5, "Curto prazo")
        sig = [h for h in hits if h["quantum"] == "shor" and h["usage"] == "signature"]
        if sig:
            self.add(a, "K02", "Assinaturas RSA/ECDSA na aplicação (JWT, webhooks)", "AUTH", 2, crit - 1, ev(sig),
                     "Isolar a escolha de algoritmo em configuração/biblioteca; planejar ML-DSA (FIPS 204) "
                     "para tokens internos.", 4, "Médio prazo")
        broken = [h for h in hits if h["classical"] == "broken" and h["usage"] in ("hash", "signature")]
        if broken:
            self.add(a, "K03", "Hash/assinatura com MD5 ou SHA-1", "CLASSICO", 3, 3, ev(broken),
                     "Substituir por SHA-256/SHA-384 (SHA-3 onde aplicável).", 1, "Imediato")
        proto = [h for h in hits if h["usage"] == "protocol" and h["classical"] == "broken"]
        if proto:
            self.add(a, "K05", "Cliente TLS de saída aceita versão legada", "CLASSICO", 3, crit, ev(proto),
                     "Fixar min_version TLSv1.2 (ideal 1.3) nas conexões de saída.", 2, "Imediato")
        grover = [h for h in hits if h["quantum"] == "grover"]
        if grover:
            self.add(a, "K04", "AES-128 em dados de longa retenção (margem reduzida por Grover)", "AGIL", 1,
                     max(1, crit - 2), ev(grover), "Padronizar AES-256 para dados de longa retenção.", 4, "Médio prazo")
        files = {h["file"] for h in hits}
        if len(files) >= 3:
            self.add(a, "K06", f"Algoritmos fixos espalhados em {len(files)} arquivos (baixa agilidade)", "AGIL",
                     3, 3, ", ".join(sorted(files)),
                     "Centralizar criptografia num módulo/serviço com algoritmo configurável (crypto-agility) "
                     "e registrar no CBOM.", 1, "Curto prazo")
        priv = [k for k in a.get("keys", []) if k["private"]]
        if priv:
            self.add(a, "K07", f"{len(priv)} chave(s) privada(s) junto ao código da aplicação", "CLASSICO", 3, crit,
                     ", ".join(f"{k['path']} ({k['key']['label']})" for k in priv),
                     "Mover para cofre/HSM (KMS), remover do repositório e rotacionar.", 1, "Imediato")
        pinned = [c for c in a.get("certificates", []) if c["is_ca"] and c["key"]["quantum"] == "shor"]
        if pinned:
            self.add(a, "K08", "Raiz de confiança embutida na aplicação (bloqueia rotação de PKI)", "AGIL", 3, crit,
                     "; ".join(f"{c['source'].replace('file:', '')} → '{c['subject'].split(',')[0]}' "
                               f"({c['key']['label']}, até {c['expires_year']})" for c in pinned),
                     "Ler a raiz de um trust store gerenciado (não do repositório) e incluir a nova raiz "
                     "P-384/ML-DSA antes de descomissionar a antiga.", 3, "Curto prazo")
        for c in a.get("certificates", []):
            if not c["is_ca"] and c["sha256"] not in self.file_cert_hashes:
                self.assess_cert(a, c)

    def assess_files(self, a: dict):
        for c in a.get("certificates", []):
            if not c["is_ca"] and c["sha256"] in self.tls_cert_hashes:
                continue  # leaf já avaliado no serviço TLS que o apresenta
            self.assess_cert(a, c)

    # ------------------------------------------------------------------ orquestração
    def run(self) -> dict:
        for a in self.inv["assets"]:
            if a.get("status") != "ok":
                continue
            {"tls": self.assess_tls, "ssh": self.assess_ssh, "code": self.assess_code,
             "files": self.assess_files}[a["type"]](a)
        order = {"Crítico": 0, "Alto": 1, "Médio": 2, "Baixo": 3, "Info": 4}
        self.findings.sort(key=lambda f: (order[f["level"]], -f["score"], f["asset"], f["rule"]))
        for i, f in enumerate(self.findings, 1):
            f["id"] = f"F-{i:03d}"
        return {"scenario": self.inv["scenario"], "crqc_horizon_years": self.z,
                "findings": self.findings, "assets": self.asset_summary(), "summary": self.summary()}

    def readiness(self, a: dict, fs: list[dict]) -> tuple[int, str]:
        cats = Counter(f["category"] for f in fs if f["level"] in ("Crítico", "Alto"))
        ok_rules = {f["rule"] for f in fs if f["category"] == "OK"}
        if cats["CLASSICO"]:
            return 0, "Vulnerável hoje"
        pq_kex = bool(ok_rules & {"T06", "S04"})
        pq_auth = "C07" in ok_rules
        if pq_kex and pq_auth:
            return 3, "PQ completo (KEX + autenticação)"
        if pq_kex:
            return 2, "PQ híbrido na troca de chaves"
        return 1, "Clássico robusto (sem PQ)"

    def asset_summary(self) -> list[dict]:
        out = []
        for a in self.inv["assets"]:
            fs = [f for f in self.findings if f["asset"] == a["id"]]
            lvl, label = self.readiness(a, fs) if a.get("type") in ("tls", "ssh") else (None, "n/a")
            out.append({"id": a["id"], "name": a.get("name"), "type": a["type"], "status": a.get("status"),
                        "criticality": a.get("criticality"), "upgradeable": a.get("upgradeable", True),
                        "findings": len([f for f in fs if f["category"] != "OK"]),
                        "max_score": max([f["score"] for f in fs], default=0),
                        "total_score": sum(f["score"] for f in fs),
                        "readiness_level": lvl, "readiness": label})
        return out

    def summary(self) -> dict:
        fs = [f for f in self.findings if f["category"] != "OK"]
        return {
            "total_findings": len(fs),
            "mitigated_controls": len([f for f in self.findings if f["category"] == "OK"]),
            "by_level": dict(Counter(f["level"] for f in fs)),
            "by_category": dict(Counter(f["category"] for f in fs)),
            "total_score": sum(f["score"] for f in fs),
            "matrix": [[len([f for f in fs if f["likelihood"] == lk and f["impact"] == im])
                        for im in range(1, 6)] for lk in range(5, 0, -1)],
        }


def assess(inv: dict) -> dict:
    return Assessor(inv).run()

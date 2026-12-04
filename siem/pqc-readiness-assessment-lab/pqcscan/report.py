"""Geração dos relatórios (Markdown + CSV) a partir dos JSONs de resultados."""
from __future__ import annotations

import csv
from pathlib import Path

from . import catalog
from .risk import CATEGORIES, HORIZON, NSA_ACTIONS

LEVEL_ICON = {"Crítico": "🔴", "Alto": "🟠", "Médio": "🟡", "Baixo": "🔵", "Info": "⚪"}
Q_ICON = {"shor": "⚠️ Shor", "grover": "◐ Grover", "resistant": "✅ PQ", "hybrid": "✅ Híbrido PQ",
          "?": "?", "n/a": "—", "none": "—"}
BOOL = {True: "✅", False: "❌", None: "n/v"}


def _t(headers: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |" for r in rows]
    return "\n".join(out)


# ------------------------------------------------------------------ Inventário
def inventory_md(inv: dict) -> str:
    s = [f"# Inventário criptográfico — cenário `{inv['scenario']}`",
         f"> Coleta: {inv['collected_at']} · cliente: `{inv['collector']['openssl_client']}` · "
         f"cliente com ML-KEM: {BOOL[inv['collector']['client_pq_capable']]} · organização: {inv['organization']}",
         "", "## 1. Serviços TLS", ""]
    rows = []
    for a in inv["assets"]:
        if a["type"] != "tls" or a.get("status") != "ok":
            continue
        p = a["tls"]
        protos = ", ".join(k for k, v in p["protocols"].items() if v)
        g = p["default"].get("group") or "—"
        gi = catalog.group_info(g) if g not in ("—", "RSA-key-transport") else {"quantum": "shor" if g == "RSA-key-transport" else "?"}
        pq = ", ".join(x for x, v in p["groups"].items() if v and x in catalog.PQ_TLS_GROUPS_TO_PROBE) or "nenhum"
        rows.append([a["id"], f"{a['host']}:{a['port']}", protos, p["default"].get("cipher") or "—",
                     f"{g} ({Q_ICON[gi['quantum']]})", BOOL[p["rsa_kex_accepted"]], pq])
    s.append(_t(["Ativo", "Endpoint", "Protocolos aceitos", "Cipher padrão", "Troca de chaves padrão",
                 "RSA estático aceito", "Grupos PQ aceitos"], rows))
    s += ["", "### Grupos TLS 1.3 sondados (`-groups`)", ""]
    gnames = catalog.CLASSIC_TLS_GROUPS_TO_PROBE + catalog.PQ_TLS_GROUPS_TO_PROBE
    rows = [[a["id"]] + [BOOL.get(a["tls"]["groups"].get(g), "—") if a["tls"]["groups"] else "—" for g in gnames]
            for a in inv["assets"] if a["type"] == "tls" and a.get("status") == "ok"]
    s.append(_t(["Ativo"] + gnames, rows))
    s += ["", "## 2. Certificados", ""]
    rows, seen = [], set()
    for a in inv["assets"]:
        for c in a.get("certificates", []):
            if c["sha256"] in seen:
                continue
            seen.add(c["sha256"])
            rows.append([a["id"], c["subject"].split("CN=")[-1].split(",")[0], "AC" if c["is_ca"] else "leaf",
                         c["key"]["label"], c["signature_algorithm"], c["not_after"],
                         Q_ICON[c["key"]["quantum"]], "✅" if c["key"].get("cnsa1") else "—"])
    s.append(_t(["Origem", "CN", "Tipo", "Chave", "Assinatura", "Validade", "Quântico", "≥ CNSA 1.0"], rows))
    for a in inv["assets"]:
        if a["type"] == "ssh" and a.get("status") == "ok":
            sh = a["ssh"]
            s += ["", f"## 3. SSH — {a['id']} (`{sh['banner']}`)", ""]
            s.append(_t(["Ordem", "KEX", "Família", "Quântico", "Clássico"],
                        [[i + 1, k["name"], k["family"], Q_ICON[k["quantum"]], k["classical"]] for i, k in enumerate(sh["kex"])]))
            s += ["", "Host keys: " + ", ".join(f"{h['type']}-{h['bits']}" for h in sh["hostkeys"]) +
                  " · Cifras: " + ", ".join(c["name"] for c in sh["ciphers"]) + " · MACs: " + ", ".join(sh["macs"])]
    for a in inv["assets"]:
        if a["type"] == "code" and a.get("status") == "ok":
            s += ["", f"## 4. Dependências criptográficas em código — {a['id']}", ""]
            s.append(_t(["Arquivo:linha", "Regra", "Primitivo", "Uso", "Quântico", "Clássico"],
                        [[f"`{h['file']}:{h['line']}`", h["rule"], h["primitive"], h["usage"], Q_ICON[h["quantum"]],
                          h["classical"]] for h in a["code_hits"]]))
            if a.get("keys"):
                s += ["", "**Material de chave encontrado:**", ""]
                s.append(_t(["Arquivo", "Tipo", "Algoritmo", "Quântico"],
                            [[f"`{k['path']}`", "privada" if k["private"] else "pública", k["key"]["label"],
                              Q_ICON[k["key"]["quantum"]]] for k in a["keys"]]))
    ext = inv.get("external", {})
    if ext:
        s += ["", "## 5. Evidências das ferramentas externas", ""]
        if "nmap" in ext:
            s += [f"**Nmap** `{ext['nmap'].get('args', '')}`", ""]
            rows = []
            for port, d in sorted(ext["nmap"]["ports"].items(), key=lambda x: int(x[0])):
                sec = d["scripts"].get("ssl-enum-ciphers")
                if sec:
                    n = sum(len(v["ciphers"]) for v in sec["protocols"].values())
                    rows.append([port, d.get("product") or d.get("service"), ", ".join(sec["protocols"]),
                                 n, sec.get("least_strength") or "—"])
                elif "ssh2-enum-algos" in d["scripts"]:
                    kx = d["scripts"]["ssh2-enum-algos"].get("kex_algorithms", [])
                    rows.append([port, d.get("product") or d.get("service"), "SSH", f"{len(kx)} KEX", "—"])
                else:
                    rows.append([port, d.get("product") or d.get("service"), "—", "—",
                                 "ssl-enum-ciphers sem resultado"])
            s.append(_t(["Porta", "Serviço", "Protocolos (Nmap)", "Suites", "Nota mínima"], rows))
        if "testssl" in ext:
            s += ["", "**testssl.sh** — contagem por severidade", ""]
            rows = [[k, v["counts"].get("CRITICAL", 0), v["counts"].get("HIGH", 0), v["counts"].get("MEDIUM", 0),
                     v["counts"].get("LOW", 0), "; ".join(x["id"] for x in v["notable"][:5]) or "—"]
                    for k, v in ext["testssl"].items()]
            s.append(_t(["Alvo", "CRITICAL", "HIGH", "MEDIUM", "LOW", "Principais IDs"], rows))
        if "pcap" in ext and "flows" in ext["pcap"]:
            s += ["", "**Wireshark/tshark** — inventário passivo dos handshakes capturados", ""]
            rows = [[port, "<br>".join(f"{c['client_hello_bytes']} B · key_share: {', '.join(c['key_shares_offered']) or '—'}"
                                       for c in f.get("client_profiles", [])),
                     "<br>".join(f"{n['version']} / {n['group'] or 'sem key_share (TLS 1.2)'}" for n in f["negotiated"])]
                    for port, f in sorted(ext["pcap"]["flows"].items(), key=lambda x: int(x[0]))]
            s += ["Dois clientes por porta: um com ML-KEM (OpenSSL 3.5) e um legado (OpenSSL 3.0).", ""]
            s.append(_t(["Porta", "ClientHello oferecido (tamanho · grupos)", "Negociado (ServerHello)"], rows))
    return "\n".join(s) + "\n"


# ------------------------------------------------------------------ Matriz de riscos
def matrix_md(ass: dict) -> str:
    m = ass["summary"]["matrix"]
    rows = [[f"**P{5 - i}**"] + [f"{LEVEL_ICON[_lvl((5 - i) * (j + 1))]} {v}" if v else "·" for j, v in enumerate(row)]
            for i, row in enumerate(m)]
    return _t(["Prob. \\ Impacto", "I1", "I2", "I3", "I4", "I5"], rows)


def _lvl(score):
    from .risk import level
    return level(score)


def findings_csv(ass: dict, out: Path):
    keys = ["id", "asset", "rule", "title", "category", "likelihood", "impact", "score", "level",
            "nsa_action", "horizon", "evidence", "recommendation"]
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(ass["findings"])


def findings_md(ass: dict, full: bool = True) -> str:
    s = []
    for f in ass["findings"]:
        if f["category"] == "OK":
            continue
        if full:
            s += [f"#### {f['id']} · {LEVEL_ICON[f['level']]} {f['level']} ({f['score']}) — {f['title']}",
                  f"- **Ativo:** `{f['asset']}` · **Categoria:** {f['category_label']} · "
                  f"**P×I:** {f['likelihood']}×{f['impact']} · **Regra:** `{f['rule']}`",
                  f"- **Evidência:** {f['evidence']}",
                  f"- **Recomendação:** {f['recommendation']}",
                  f"- **Ação NSA:** {f['nsa_action']} — {f['nsa_action_label']} · **Horizonte:** {f['horizon']} "
                  f"({HORIZON[f['horizon']]})", ""]
    return "\n".join(s)


def findings_table(ass: dict, levels=("Crítico", "Alto", "Médio", "Baixo")) -> str:
    rows = [[f["id"], f"{LEVEL_ICON[f['level']]} {f['level']}", f["score"], f"`{f['asset']}`", f["title"],
             f["category"]] for f in ass["findings"] if f["level"] in levels and f["category"] != "OK"]
    return _t(["ID", "Nível", "Score", "Ativo", "Achado", "Cat."], rows)


def mitigated_table(ass: dict) -> str:
    rows = [[f"`{f['asset']}`", f["title"], f["evidence"]] for f in ass["findings"] if f["category"] == "OK"]
    return _t(["Ativo", "Controle PQ verificado", "Evidência"], rows) if rows else "_Nenhum controle PQ presente._"


def blind_spots_md(inv: dict) -> str:
    """Onde Nmap/testssl.sh não enxergaram o que a sonda PQ confirmou — lição metodológica."""
    ext, rows = inv.get("external", {}), []
    nm = ext.get("nmap", {}).get("ports", {})
    for a in inv["assets"]:
        if a["type"] != "tls" or a.get("status") != "ok":
            continue
        port = str(a["port"])
        d = nm.get(port) or {}
        if a["tls"]["default"].get("ok") and "ssl-enum-ciphers" not in d.get("scripts", {}):
            rows.append([f"`{a['id']}`", "Nmap ssl-enum-ciphers",
                         f"Sem resultado (serviço identificado como `{d.get('product') or d.get('service')}`); "
                         f"sonda PQ confirmou {a['tls']['default']['protocol']} / {a['tls']['default']['group']}"])
        for art in ext.get("testssl", {}).get(port, {}).get("artifacts", []):
            rows.append([f"`{a['id']}`", f"testssl.sh `{art['id']}`",
                         f"{art['severity']} sem texto de achado — falha da sonda; s_client confirmou "
                         f"{a['tls']['default']['protocol']}, grupo `{a['tls']['default']['group']}`, "
                         f"assinatura `{a['tls']['default'].get('peer_sig')}`"])
    if not rows:
        return "_Nenhuma divergência entre ferramentas._"
    return ("Endpoints só-TLS 1.3 / só-PQ quebram premissas de scanners clássicos. Sem um cliente com ML-KEM, "
            "esses serviços pareceriam **inacessíveis ou com erro** — e não **mais seguros**.\n\n" +
            _t(["Ativo", "Ferramenta", "Comportamento observado"], rows))


# ------------------------------------------------------------------ Relatório técnico
def technical_md(inv_b, ass_b, inv_r, ass_r, val, pcap_b=None, pcap_r=None) -> str:
    sb, sr = ass_b["summary"], ass_r["summary"]
    cats = "\n".join(f"| `{k}` | {v} |" for k, v in CATEGORIES.items())
    nsa = "\n".join(f"| {k} | {v} |" for k, v in NSA_ACTIONS.items())
    s = [
        "# Relatório Técnico — Avaliação de Prontidão para Criptografia Pós-Quântica",
        "",
        f"**Organização avaliada:** {inv_b['organization']} — ambiente de laboratório isolado  ",
        f"**Coleta baseline:** {inv_b['collected_at']} · **Coleta pós-remediação:** {inv_r['collected_at']}  ",
        f"**Cliente de auditoria:** `{inv_b['collector']['openssl_client']}` (ML-KEM: {BOOL[inv_b['collector']['client_pq_capable']]})  ",
        f"**Premissa de horizonte de CRQC (Z):** {ass_b['crqc_horizon_years']:g} anos — premissa de cenário, não previsão",
        "",
        "> **Escopo e limite da conclusão.** Este relatório avalia **prontidão para a transição** pós-quântica. "
        "Identificar RSA, ECDSA ou ECDHE **não** significa que um sistema esteja comprometido ou seja explorável "
        "hoje. Riscos clássicos atuais e exposições quânticas futuras são reportados em categorias separadas.",
        "",
        "## 1. Metodologia",
        "",
        "Três etapas: **Discovery** (sondas ativas `openssl s_client` 3.5, leitura do `SSH_MSG_KEXINIT`, Nmap NSE, "
        "testssl.sh, captura passiva com tshark, varredura de código e de arquivos PEM) → **Assessment** "
        "(classificação por categoria e pontuação P×I, com P de confidencialidade derivada da desigualdade de Mosca) → "
        "**Remediation** (novas configurações, nova PKI, nova varredura e validação objetiva). Detalhes em "
        "`docs/03-metodologia-de-risco.md`.",
        "",
        "| Categoria | Significado |", "|---|---|", cats,
        "",
        "## 2. Resultado do Discovery (baseline)",
        "",
        "O inventário completo está em [`inventario-baseline.md`](inventario-baseline.md) e o CBOM "
        "(CycloneDX 1.6) em [`cbom-baseline.json`](cbom-baseline.json). Resumo por ativo:",
        "",
        _t(["Ativo", "Tipo", "Criticidade", "Achados", "Score total", "Prontidão PQ"],
           [[f"`{a['id']}`", a["type"], a["criticality"], a["findings"], a["total_score"], a["readiness"]]
            for a in ass_b["assets"]]),
        "",
        "## 3. Assessment (baseline)",
        "",
        f"**{sb['total_findings']} achados** · score total **{sb['total_score']}** · por nível: " +
        ", ".join(f"{LEVEL_ICON[k]} {k}: {sb['by_level'].get(k, 0)}" for k in ("Crítico", "Alto", "Médio", "Baixo")) +
        " · por categoria: " + ", ".join(f"`{k}` {v}" for k, v in sb["by_category"].items()),
        "",
        "### 3.1 Matriz de riscos", "", matrix_md(ass_b), "",
        "![Matriz de riscos](img/matriz-de-riscos.png)", "",
        "### 3.2 Achados (detalhe)", "", findings_md(ass_b),
        "## 4. Remediation", "",
        "Alterações aplicadas (arquivos em `lab/services/*/remediated` e `lab/pki/gen_pki.sh`):", "",
        _t(["Ativo", "Antes", "Depois"], [
            ["`corp-web`", "TLS 1.2, ECDHE P-256 + RSA estático aceito, RSA-2048",
             "TLS 1.3 só; X25519MLKEM768 › SecP384r1MLKEM1024 › X25519 (fallback); ECDSA P-384"],
            ["`api-gateway`", "TLS 1.2/1.3, X25519/P-256, ECDSA P-256",
             "TLS 1.3 só; **somente** grupos híbridos (perfil estrito M2M); ECDSA P-384"],
            ["`legacy-portal`", "TLS 1.0–1.2, RSA estático, 3DES, RSA-1024/SHA-1 autoassinado",
             "**Sistema travado:** TLS 1.2 ECDHE P-384 + AES-256-GCM, ECDSA P-384; exceção formal + plano"],
            ["`vpn-ssh`", "group14-sha1, gex-sha1, ssh-rsa, CBC, hmac-sha1, sem PQ",
             "KEX híbrido primeiro (sntrup761x25519 / mlkem768x25519 conforme versão), Ed25519/P-384, AEAD, ETM"],
            ["PKI", "Raiz RSA-2048 válida até 2046", "Raiz de transição G2 ECDSA P-384 (4 anos) + raiz **ML-DSA-65** (PoC)"],
            ["`pq-internal` (novo)", "—", "Canal interno ML-DSA-65 + X25519MLKEM768 (PoC “PQ completo”)"],
            ["`payments-api`", "RSA-OAEP, ECDH estático, RS256, MD5/SHA-1, AES-128",
             "**Plano** de migração (docs/06) — código não alterado no lab"],
        ]),
        "",
        "## 5. Validação (nova varredura)",
        "",
        f"**{val['passed']} verificações passaram**, {val['failed']} falharam e {val['exceptions']} são exceções "
        f"documentadas. Score total de risco: **{val['score_before']} → {val['score_after']} "
        f"(−{str(val['reduction_pct']).replace('.', ',')}%)**.",
        "",
        _t(["Ativo", "Verificação", "Antes", "Depois", "Resultado"],
           [[f"`{r['asset']}`", r["check"], BOOL[r["before"]], BOOL[r["after"]],
             {"PASSA": "✅ PASSA", "FALHA": "❌ FALHA", "EXCEÇÃO": "⚠️ EXCEÇÃO"}[r["result"]]] for r in val["checks"]]),
        "",
        "### 5.1 Controles pós-quânticos verificados", "", mitigated_table(ass_r), "",
        "### 5.1.1 Pontos cegos das ferramentas clássicas", "", blind_spots_md(inv_r), "",
        "### 5.2 Prontidão por ativo", "",
        _t(["Ativo", "Antes", "Depois", "Score antes → depois"],
           [[f"`{x['id']}`", x["readiness_before"] or "—", x["readiness_after"],
             f"{x['score_before'] if x['score_before'] is not None else '—'} → {x['score_after']}"]
            for x in val["by_asset"]]),
        "",
        "![Score por ativo](img/score-por-ativo.png)", "",
        "### 5.3 Riscos residuais (pós-remediação)", "",
        findings_table(ass_r), "",
        "Inventário pós-remediação: [`inventario-remediado.md`](inventario-remediado.md) · CBOM: "
        "[`cbom-remediado.json`](cbom-remediado.json) · achados em CSV: `achados-*.csv`.",
        "",
        "## 6. Mapeamento para as ações imediatas da NSA (dez/2026)", "",
        "| # | Ação |", "|---|---|", nsa, "",
        _t(["Ação", "Achados baseline relacionados"],
           [[f"{k} — {v}", ", ".join(f["id"] for f in ass_b["findings"] if f["nsa_action"] == k) or "—"]
            for k, v in NSA_ACTIONS.items()]),
        "",
        "## 7. Limitações",
        "",
        "- Ambiente de laboratório com empresa fictícia; volumes, clientes e tráfego reais não foram modelados.",
        "- A probabilidade quântica depende da premissa Z (horizonte de CRQC). Mudar Z muda a priorização — "
        "rode `pqcscan assess --crqc-horizon N` para análise de sensibilidade.",
        "- O scanner de código é baseado em regras (regex): não substitui análise semântica/SAST e pode ter falsos "
        "negativos (criptografia em bibliotecas de terceiros, HSM, KMS em nuvem).",
        "- Assinaturas pós-quânticas em TLS público (ML-DSA em certificados de navegador) ainda não são suportadas pelo "
        "ecossistema; a PoC ML-DSA é restrita a clientes controlados.",
    ]
    return "\n".join(s) + "\n"


# ------------------------------------------------------------------ Relatório executivo
def executive_md(inv_b, ass_b, ass_r, val) -> str:
    sb, sr = ass_b["summary"], ass_r["summary"]
    hndl_b = [f for f in ass_b["findings"] if f["category"] == "HNDL"]
    tls_assets = [a for a in ass_r["assets"] if a["type"] in ("tls", "ssh")]
    pq_after = [a for a in tls_assets if (a["readiness_level"] or 0) >= 2]
    top = [f for f in ass_b["findings"] if f["category"] != "OK"][:5]
    s = [
        "# Relatório Executivo — Prontidão Pós-Quântica",
        f"**{inv_b['organization']}** · ambiente de laboratório · avaliação baseline + remediação + validação",
        "",
        "## Em uma frase",
        "",
        f"Os serviços avaliados estavam **seguros pelos padrões clássicos em parte, mas 0% preparados para a transição "
        f"pós-quântica**; após a remediação, **{len(pq_after)} de {len(tls_assets)} serviços de rede** negociam troca de "
        f"chaves híbrida pós-quântica e o risco total caiu **{str(val['reduction_pct']).replace('.', ',')}%**.",
        "",
        "## Números-chave",
        "",
        _t(["Indicador", "Baseline", "Pós-remediação"], [
            ["Achados de risco", sb["total_findings"], sr["total_findings"]],
            ["🔴 Críticos", sb["by_level"].get("Crítico", 0), sr["by_level"].get("Crítico", 0)],
            ["🟠 Altos", sb["by_level"].get("Alto", 0), sr["by_level"].get("Alto", 0)],
            ["Exposições “harvest now, decrypt later”", len(hndl_b),
             len([f for f in ass_r["findings"] if f["category"] == "HNDL"])],
            ["Serviços de rede com PQ híbrido", "0", f"{len(pq_after)} / {len(tls_assets)}"],
            ["Score total de risco", sb["total_score"], sr["total_score"]],
        ]),
        "",
        "![Matriz de riscos](img/matriz-de-riscos.png)",
        "",
        "## O que isso significa (sem jargão)",
        "",
        "- **Não há sistema “quebrado” por computação quântica hoje.** O risco é de **calendário**: dados com sigilo de "
        "longo prazo (cartões, dados de clientes, contratos) trafegam protegidos por RSA/ECC. Quem gravar esse tráfego "
        "agora poderá decifrá-lo quando existir um computador quântico relevante — por isso a troca de chaves é a "
        "prioridade número um.",
        "- **Assinaturas e certificados** são menos urgentes (não têm efeito retroativo), **exceto raízes de confiança "
        "de longa validade**, que precisam ser planejadas com anos de antecedência.",
        "- Parte dos achados **não é quântica**: TLS 1.0, SHA-1 e chaves RSA-1024 são problemas **de hoje** e foram "
        "tratados primeiro.",
        "",
        "## Principais riscos encontrados (baseline)",
        "",
        _t(["#", "Risco", "Ativo", "Nível"],
           [[i + 1, f["title"], f"`{f['asset']}`", f"{LEVEL_ICON[f['level']]} {f['level']}"] for i, f in enumerate(top)]),
        "",
        "## O que já foi feito",
        "",
        "1. Inventário completo e CBOM (lista máquina-legível de toda a criptografia).",
        "2. TLS 1.3 com troca de chaves **híbrida ML-KEM** nos serviços críticos (internet banking e APIs de pagamento).",
        "3. SSH administrativo com troca de chaves híbrida pós-quântica.",
        "4. Raiz de certificação de transição (ECDSA P-384, validade curta) e **prova de conceito de raiz pós-quântica (ML-DSA)**.",
        "5. Sistema de terceiro sem suporte (portal de parceiros) **endurecido e formalmente excetuado**, com plano de saída.",
        "",
        "## Riscos que permanecem e decisões pedidas",
        "",
        findings_table(ass_r, levels=("Crítico", "Alto")) if any(
            f["level"] in ("Crítico", "Alto") for f in ass_r["findings"]) else "_Nenhum risco crítico/alto residual._",
        "",
        "**Decisões necessárias da liderança:**",
        "",
        "- Aprovar o **projeto de migração da criptografia da aplicação de pagamentos** (cofre de cartões e tokens), "
        "hoje o maior risco residual de confidencialidade.",
        "- Exigir **roadmap pós-quântico contratual** do fornecedor do portal de parceiros — ou orçar a substituição.",
        "- Incluir requisitos PQC (TLS 1.3 + ML-KEM híbrido, agilidade criptográfica) em **todas as novas aquisições**.",
        "",
        "## Roadmap recomendado",
        "",
        _t(["Horizonte", "Ações"], [
            ["**0–3 meses**", "Manter o inventário/CBOM vivo no pipeline · eliminar chaves privadas do repositório · "
                              "corrigir MD5/SHA-1 e TLS mínimo da aplicação"],
            ["**3–12 meses**", "Migrar key-wrapping do cofre de cartões para ML-KEM (híbrido) · centralizar "
                               "criptografia num serviço com algoritmo configurável · OpenSSH ≥ 9.9 (ML-KEM)"],
            ["**12–36 meses**", "PKI pós-quântica (ML-DSA) para uso interno · substituir o portal legado · "
                                "data de corte do fallback clássico no TLS"],
        ]),
        "",
        "_Relatório técnico completo: [`relatorio-tecnico.md`](relatorio-tecnico.md)._",
    ]
    return "\n".join(s) + "\n"

# Post para LinkedIn

> Rascunho pronto. Anexe como **carrossel em PDF** (ou 3 imagens): (1) `reports/img/matriz-de-riscos.png`,
> (2) a tabela da captura passiva com 1.515 × 294 bytes, (3) `reports/img/score-por-ativo.png`.
> Publique o link do repositório no **primeiro comentário** (o algoritmo entrega menos posts com link no corpo).

---

Um scanner deu nota A para um servidor que **não está nem um pouco pronto** para a computação quântica.

Esta semana a NSA publicou um aviso pedindo transição **imediata** para criptografia pós-quântica. Em vez de só ler, montei um laboratório para responder na prática: como uma empresa descobre onde está exposta — e o que dá para corrigir hoje?

Construí a infraestrutura de uma fintech fictícia e rodei uma avaliação em 3 etapas:

→ Discovery: OpenSSL 3.5, Nmap, testssl.sh, Wireshark e um scanner próprio em Python mapeando TLS, SSH, certificados e criptografia escondida no código
→ Assessment: cada achado classificado como risco de HOJE ou exposição FUTURA, priorizado pela vida útil do dado (desigualdade de Mosca)
→ Remediation: TLS 1.3 com troca de chaves híbrida ML-KEM, SSH pós-quântico, nova PKI com prova de conceito ML-DSA — e nova varredura para provar o resultado

Os números:
✅ Risco total: −58,6%
✅ Achados críticos: 5 → 1
✅ Serviços com troca de chaves pós-quântica: 0 → 4
✅ 19 verificações aprovadas, 0 reprovadas, 2 exceções documentadas

O que mais me ensinou:
🔹 Encontrar RSA não é encontrar uma vulnerabilidade. O risco real hoje é "coletar agora, decifrar depois" — por isso troca de chaves vem antes de certificado.
🔹 Ferramentas clássicas ficam cegas: depois da migração, o Nmap não conseguiu ler os servidores só-PQ. Sem um cliente moderno, eles parecem quebrados, não mais seguros.
🔹 Pós-quântico tem custo: o handshake inicial saltou de 294 para 1.515 bytes.
🔹 Nem tudo se corrige — um sistema de terceiro virou exceção formal, com plano de saída.

Entregáveis: inventário, CBOM (CycloneDX), matriz de riscos, relatório executivo e técnico.

Este projeto complementa meu lab de Threat Hunting com Elastic: lá, detectar comportamento; aqui, gerenciar exposição criptográfica.

Ambiente 100% fictício e isolado. Repositório no primeiro comentário 👇

#CyberSecurity #PostQuantum #PQC #Cryptography #VulnerabilityManagement #TLS #InfoSec #BlueTeam #NIST

---

**Primeiro comentário:**
🔗 Repositório completo (código, evidências e relatórios): [LINK DO REPOSITÓRIO]

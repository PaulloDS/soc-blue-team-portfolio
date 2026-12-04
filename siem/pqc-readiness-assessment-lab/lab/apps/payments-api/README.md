# payments-api (FICTÍCIA — alvo do scanner de dependências criptográficas)

Código **ilustrativo e não executável em produção**, escrito para conter padrões reais de
uso de criptografia que um inventário precisa encontrar *fora* da camada de rede:

| Arquivo | Dependência criptográfica plantada |
|---|---|
| `src/tokens.py` | JWT assinado com **RS256** (RSA-2048) |
| `src/vault.py` | *Envelope encryption* de dados de cartão com **RSA-OAEP** + **AES-128-GCM** (alvo clássico de *harvest now, decrypt later*) |
| `src/partner_link.py` | Acordo de chaves **ECDH P-256 estático** com banco parceiro |
| `src/legacy_utils.py` | **MD5** e **SHA-1** para integridade |
| `src/webhook-signer.js` | Node.js: `generateKeyPairSync('rsa')` e assinatura **RSA-SHA1** |
| `config/settings.yaml` | Algoritmos *hardcoded* em configuração (`RS256`, `TLSv1`) |
| `keys/` | Chaves geradas por `lab/pki/gen_pki.sh` (não versionadas) |

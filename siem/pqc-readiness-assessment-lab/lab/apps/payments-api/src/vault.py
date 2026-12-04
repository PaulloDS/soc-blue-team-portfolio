"""Cofre de PAN (número de cartão) com envelope encryption (FICTÍCIO).

Os dados ficam armazenados por ANOS (retenção regulatória). A chave de dados AES é
"embrulhada" com RSA-OAEP: quem copiar o banco hoje poderá desembrulhar no futuro com
um computador quântico relevante -> cenário típico de harvest now, decrypt later.
"""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEK = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def protect_pan(pan: str) -> dict:
    dek = AESGCM.generate_key(bit_length=128)
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, pan.encode(), None)
    wrapped = KEK.public_key().encrypt(
        dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return {"ct": ct, "nonce": nonce, "wrapped_dek": wrapped}


def export_kek_pub() -> bytes:
    return KEK.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)

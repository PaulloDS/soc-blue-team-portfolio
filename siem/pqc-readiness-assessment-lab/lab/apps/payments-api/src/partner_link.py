"""Canal de liquidação com banco parceiro (FICTÍCIO): ECDH estático P-256."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

with open("keys/ecdh_static_p256.pem", "rb") as f:
    OUR_KEY = serialization.load_pem_private_key(f.read(), password=None)


def session_key(peer_public_pem: bytes) -> bytes:
    peer = serialization.load_pem_public_key(peer_public_pem)
    shared = OUR_KEY.exchange(ec.ECDH(), peer)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"settlement").derive(shared)


def new_ephemeral():
    return ec.generate_private_key(ec.SECP256R1())

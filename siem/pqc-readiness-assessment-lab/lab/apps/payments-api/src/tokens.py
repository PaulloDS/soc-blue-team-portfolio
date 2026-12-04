"""Emissão de tokens de sessão para o app mobile (FICTÍCIO)."""
import datetime as dt

import jwt  # PyJWT

with open("keys/jwt_signing_rs256.pem", "rb") as f:
    PRIVATE_KEY = f.read()


def issue_token(customer_id: str) -> str:
    claims = {"sub": customer_id, "exp": dt.datetime.utcnow() + dt.timedelta(minutes=15)}
    # Algoritmo fixo no código: trocar por um esquema PQ exigirá mudança de código.
    return jwt.encode(claims, PRIVATE_KEY, algorithm="RS256")

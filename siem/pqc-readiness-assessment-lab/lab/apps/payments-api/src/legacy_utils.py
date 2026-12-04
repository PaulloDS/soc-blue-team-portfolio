"""Utilitários herdados (FICTÍCIO)."""
import hashlib


def etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()


def file_fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def audit_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

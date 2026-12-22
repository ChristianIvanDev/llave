"""Valores al azar y huellas."""

import base64
import hashlib
import hmac
import secrets


def nuevo() -> str:
    """256 bits al azar."""
    return secrets.token_urlsafe(32)


def huella(valor: str) -> str:
    """Lo que se guarda en lugar del valor. Basta SHA-256 porque son valores al azar; las contraseñas usan Argon2id."""
    return hashlib.sha256(valor.encode()).hexdigest()


def iguales(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def reto_pkce(verificador: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest()).rstrip(b"=").decode()

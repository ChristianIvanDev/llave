"""Códigos de seis dígitos que cambian cada 30 segundos (RFC 6238)."""

import base64
import hmac
import secrets
from urllib.parse import quote, urlencode

PASO = 30


def nuevo_secreto() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def codigo(secreto: str, contador: int, digitos: int = 6) -> str:
    resumen = hmac.digest(base64.b32decode(secreto), contador.to_bytes(8), "sha1")
    inicio = resumen[-1] & 15
    numero = int.from_bytes(resumen[inicio : inicio + 4]) & 0x7FFFFFFF
    return str(numero % 10**digitos).zfill(digitos)


def contador_valido(secreto: str, dado: str, ahora: float) -> int | None:
    """El paso al que corresponde el código. Acepta uno antes y uno después, por si el reloj del teléfono no es exacto."""
    if len(dado) != 6 or not dado.isascii() or not dado.isdigit():
        return None
    actual = int(ahora) // PASO
    encontrado = None
    for contador in (actual - 1, actual, actual + 1):
        if hmac.compare_digest(codigo(secreto, contador), dado):
            encontrado = contador
    return encontrado


def enlace(secreto: str, correo: str) -> str:
    return f"otpauth://totp/{quote('Llave:' + correo)}?{urlencode({'secret': secreto, 'issuer': 'Llave'})}"

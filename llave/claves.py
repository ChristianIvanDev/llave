"""Las llaves con que se firma, y su relevo."""

import base64
import hashlib
import json
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _b64(datos: bytes) -> str:
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


def nueva_pem() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class Llavero:
    """Firma con la última llave y publica todas, para que lo firmado antes de un relevo siga siendo válido."""

    def __init__(self, pems: list[bytes]):
        if not pems:
            raise ValueError("Hace falta al menos una llave para firmar.")
        self._llaves = []
        self.publicas = []
        for pem in pems:
            privada = serialization.load_pem_private_key(pem, None)
            if not isinstance(privada, ec.EllipticCurvePrivateKey) or privada.curve.name != "secp256r1":
                raise ValueError("Las llaves deben ser P-256.")
            n = privada.public_key().public_numbers()
            jwk = {"crv": "P-256", "kty": "EC", "x": _b64(n.x.to_bytes(32)), "y": _b64(n.y.to_bytes(32))}
            # El nombre sale de la propia llave (RFC 7638): no hay que inventarlo ni coordinarlo.
            kid = _b64(hashlib.sha256(json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()).digest())
            self._llaves.append((kid, privada))
            self.publicas.append({**jwk, "kid": kid, "use": "sig", "alg": "ES256"})

    @classmethod
    def de_carpeta(cls, carpeta: Path) -> "Llavero":
        """Una llave por archivo .pem, en orden de nombre. La última es la que firma."""
        return cls([a.read_bytes() for a in sorted(carpeta.glob("*.pem"))])

    def firmar(self, datos: dict, tipo: str) -> str:
        kid, privada = self._llaves[-1]
        return jwt.encode(datos, privada, algorithm="ES256", headers={"kid": kid, "typ": tipo})

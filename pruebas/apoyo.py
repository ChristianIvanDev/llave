"""Lo que comparten las pruebas: un reloj que se adelanta, dos aplicaciones y un dispositivo con passkeys."""

import hashlib
import json
import os
from urllib.parse import parse_qs, urlsplit

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url

from llave.oauth import App
from llave.secretos import huella, reto_pkce

EMISOR = "https://llave.test"
CLAVE = "caballo correcto grapa"
REGRESO = "https://almacen.test/regreso"
VERIFICADOR = "v" * 43
SECRETO = "secreto-de-reportes"
APPS = [
    App.leer({"id": "almacen", "nombre": "Almacén", "regresos": [REGRESO], "audiencia": "api-almacen"}),
    App.leer(
        {
            "id": "reportes",
            "nombre": "Reportes",
            "regresos": ["https://reportes.test/regreso"],
            "audiencia": "api-reportes",
            "alcances": ["openid", "email"],
            "secreto_sha256": huella(SECRETO),
        }
    ),
]


class Reloj:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def pedido(**cambios) -> dict:
    base = {
        "client_id": "almacen",
        "redirect_uri": REGRESO,
        "response_type": "code",
        "scope": "openid profile roles",
        "state": "estado-1",
        "nonce": "nonce-1",
        "code_challenge": reto_pkce(VERIFICADOR),
        "code_challenge_method": "S256",
    }
    return {k: v for k, v in (base | cambios).items() if v is not None}


def de_url(url: str) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def con_codigo(x, cuenta, **cambios):
    """Abre sesión y devuelve (código, cookie)."""
    cookie = x.sesiones.abrir(cuenta.id, ("pwd",), "Firefox")
    url = x.oauth.dar_codigo(x.oauth.revisar_pedido(pedido(**cambios)), x.sesiones.de_cookie(cookie))
    return de_url(url)["code"], cookie


def canjear(x, codigo, app="almacen", regreso=REGRESO, verificador=VERIFICADOR):
    return x.oauth.canjear(x.oauth.apps[app], codigo, regreso, verificador)


class Dispositivo:
    """Se comporta como un teléfono con passkeys, y también puede mentir."""

    def __init__(self, sitio="llave.test", origen=EMISOR, verifica=True, cuenta_usos=True):
        self.sitio, self.origen, self.verifica = sitio, origen, verifica
        self.llave = ec.generate_private_key(ec.SECP256R1())
        self.id = os.urandom(16)
        self.usos = 0
        self.cuenta_usos = cuenta_usos

    def _datos(self, extra=b"", banderas=0):
        self.usos += self.cuenta_usos
        banderas |= 0x01 | (0x04 if self.verifica else 0)
        return hashlib.sha256(self.sitio.encode()).digest() + bytes([banderas]) + self.usos.to_bytes(4) + extra

    def _cliente(self, tipo, reto):
        return json.dumps({"type": tipo, "challenge": reto, "origin": self.origen, "crossOrigin": False}).encode()

    def _sobre(self, respuesta):
        i = bytes_to_base64url(self.id)
        r = {k: bytes_to_base64url(v) for k, v in respuesta.items()}
        return {"id": i, "rawId": i, "type": "public-key", "response": r, "clientExtensionResults": {}}

    def crear(self, opciones):
        n = self.llave.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32), -3: n.y.to_bytes(32)})
        datos = self._datos(bytes(16) + len(self.id).to_bytes(2) + self.id + cose, 0x40)
        objeto = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": datos})
        return self._sobre({"clientDataJSON": self._cliente("webauthn.create", opciones["challenge"]), "attestationObject": objeto})

    def firmar(self, opciones):
        datos, cliente = self._datos(), self._cliente("webauthn.get", opciones["challenge"])
        firma = self.llave.sign(datos + hashlib.sha256(cliente).digest(), ec.ECDSA(hashes.SHA256()))
        return self._sobre({"clientDataJSON": cliente, "authenticatorData": datos, "signature": firma})

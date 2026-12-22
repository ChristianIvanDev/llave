"""Entrar con contraseña y, si la cuenta lo tiene, con segundo factor."""

import json
import time
from collections.abc import Callable
from dataclasses import dataclass

from .almacen import Efimero
from .cuentas import Cuentas
from .secretos import huella, nuevo
from .sesiones import Sesiones

VENTANA = 15 * 60
POR_CUENTA_Y_RED = 5
POR_RED = 50
POR_SEGUNDO = 5
POR_CUENTA_SEGUNDO = 20


class NoEntra(Exception):
    """El mensaje se puede mostrar: no dice si el correo existe."""


class DemasiadosIntentos(NoEntra):
    def __init__(self):
        super().__init__("Demasiados intentos. Espera 15 minutos.")


@dataclass(frozen=True)
class Resultado:
    cookie: str | None = None
    pendiente: str | None = None  # falta el segundo factor


class Entrada:
    def __init__(self, cuentas: Cuentas, sesiones: Sesiones, efimero: Efimero, ahora: Callable[[], float] = time.time):
        self._c, self._s, self._e, self._ahora = cuentas, sesiones, efimero, ahora

    def _contar(self, que: str, tope: int) -> None:
        # Se cuenta antes de comprobar: muchas peticiones a la vez no se cuelan entre la revisión y la cuenta.
        if self._e.sumar(f"intentos:{huella(que)}", VENTANA) > tope:
            raise DemasiadosIntentos

    def con_clave(self, correo: str, clave: str, red: str, navegador: str) -> Resultado:
        quien = f"{correo.strip().lower()}|{red}"
        self._contar(f"red|{red}", POR_RED)
        self._contar(f"clave|{quien}", POR_CUENTA_Y_RED)
        cuenta = self._c.comprobar_clave(correo, clave)
        if cuenta is None:
            raise NoEntra("El correo o la contraseña no son correctos.")
        self._e.borrar(f"intentos:{huella(f'clave|{quien}')}")
        if cuenta.con_totp:
            pendiente = nuevo()
            self._e.poner(f"pendiente:{huella(pendiente)}", json.dumps(cuenta.id), 300)
            return Resultado(pendiente=pendiente)
        return Resultado(cookie=self._s.abrir(cuenta.id, ("pwd",), navegador))

    def con_segundo(self, pendiente: str, codigo: str, navegador: str) -> Resultado:
        clave = f"pendiente:{huella(pendiente)}"
        crudo = self._e.leer(clave)
        if crudo is None:
            raise NoEntra("Pasó demasiado tiempo. Empieza de nuevo.")
        cuenta = json.loads(crudo)
        # Dos topes: por este intento y por cuenta. Sin el segundo, quien ya sabe la contraseña probaría sin fin.
        self._contar(f"segundo|{huella(pendiente)}", POR_SEGUNDO)
        self._contar(f"segundo-cuenta|{cuenta}", POR_CUENTA_SEGUNDO)
        if not self._c.comprobar_segundo(cuenta, codigo, self._ahora()):
            raise NoEntra("El código no es correcto o ya se usó.")
        if self._e.tomar(clave) is None:
            raise NoEntra("Pasó demasiado tiempo. Empieza de nuevo.")
        self._e.borrar(f"intentos:{huella(f'segundo-cuenta|{cuenta}')}")
        return Resultado(cookie=self._s.abrir(cuenta, ("pwd", "otp", "mfa"), navegador))

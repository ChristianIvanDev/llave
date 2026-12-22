"""Para las aplicaciones: comprobar un permiso de acceso emitido por Llave."""

import time
from collections.abc import Callable

import jwt


class PermisoInvalido(Exception):
    pass


class Verificador:
    def __init__(self, emisor: str, audiencia: str, jwks: dict, tipo: str = "at+jwt", ahora: Callable[[], float] = time.time):
        self._emisor, self._audiencia, self._tipo, self._ahora = emisor, audiencia, tipo, ahora
        self._llaves = {k["kid"]: jwt.PyJWK(k, algorithm="ES256").key for k in jwks["keys"]}

    def comprobar(self, permiso: str) -> dict:
        try:
            cabeza = jwt.get_unverified_header(permiso)
            # El tipo separa un permiso de acceso de una identificación: los firma la misma llave y no son intercambiables.
            if cabeza.get("typ") != self._tipo or cabeza.get("kid") not in self._llaves:
                raise PermisoInvalido("tipo o llave desconocidos")
            datos = jwt.decode(
                permiso,
                self._llaves[cabeza["kid"]],
                # El algoritmo lo fija quien comprueba, nunca lo que diga el permiso.
                algorithms=["ES256"],
                audience=self._audiencia,
                issuer=self._emisor,
                options={
                    "require": ["exp", "iat", "sub", "aud", "iss"],
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.PyJWTError as e:
            raise PermisoInvalido(str(e)) from None
        # Con el reloj que se le dio, para poder probar el paso del tiempo.
        if not isinstance(datos["exp"], int) or datos["exp"] <= self._ahora():
            raise PermisoInvalido("ya venció")
        return datos

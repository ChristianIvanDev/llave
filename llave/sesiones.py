"""Sesiones que se pueden ver y cerrar desde cualquier lado."""

import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from .almacen import Efimero
from .secretos import huella, nuevo

SIN_USO = 2 * 3600
MAXIMO = 12 * 3600


@dataclass(frozen=True)
class Sesion:
    id: str  # la huella del valor de la cookie: sirve para señalarla, no para entrar con ella
    cuenta: str
    metodos: tuple[str, ...]
    entro: int
    vista: int
    navegador: str


class Sesiones:
    def __init__(self, efimero: Efimero, ahora: Callable[[], float] = time.time):
        self._e = efimero
        self._ahora = ahora

    def abrir(self, cuenta: str, metodos: tuple[str, ...], navegador: str) -> str:
        """Devuelve el valor de la cookie. Siempre es nuevo: entrar nunca reutiliza una sesión anterior."""
        cookie, t = nuevo(), int(self._ahora())
        s = Sesion(huella(cookie), cuenta, metodos, t, t, navegador[:200])
        self._e.poner(f"sesion:{s.id}", json.dumps(asdict(s)), SIN_USO)
        self._e.agregar(f"sesiones:{cuenta}", s.id, MAXIMO)
        return cookie

    def _leer(self, id_: str) -> tuple[str, Sesion] | None:
        crudo = self._e.leer(f"sesion:{id_}")
        if crudo is None:
            return None
        d = json.loads(crudo)
        s = Sesion(**{**d, "metodos": tuple(d["metodos"])})
        if self._ahora() >= s.entro + MAXIMO:
            return None
        return crudo, s

    def de_cookie(self, cookie: str | None) -> Sesion | None:
        if not cookie or not (leida := self._leer(huella(cookie))):
            return None
        crudo, s = leida
        t = int(self._ahora())
        if t - s.vista >= 60:
            vista = Sesion(**{**asdict(s), "vista": t})
            # Se cambia solo si sigue igual. Un «poner» a secas reviviría una sesión que otra petición acaba de cerrar.
            if not self._e.cambiar(f"sesion:{s.id}", crudo, json.dumps(asdict(vista)), SIN_USO):
                releida = self._leer(s.id)
                return releida[1] if releida else None
            return vista
        return s

    def viva(self, id_: str) -> Sesion | None:
        leida = self._leer(id_)
        return leida[1] if leida else None

    def quedan(self, s: Sesion) -> int:
        return max(int(s.entro + MAXIMO - self._ahora()), 1)

    def de_cuenta(self, cuenta: str) -> list[Sesion]:
        vivas = []
        for id_ in self._e.miembros(f"sesiones:{cuenta}"):
            if s := self.viva(id_):
                vivas.append(s)
            else:
                self._e.quitar(f"sesiones:{cuenta}", id_)
        return sorted(vivas, key=lambda s: (-s.vista, s.id))

    def cerrar(self, cuenta: str, id_: str) -> bool:
        """Solo cierra sesiones de esa cuenta: el identificador por sí solo no da permiso."""
        s = self.viva(id_)
        if s is None or s.cuenta != cuenta:
            return False
        self._e.quitar(f"sesiones:{cuenta}", id_)
        return self._e.borrar(f"sesion:{id_}")

    def cerrar_todas(self, cuenta: str, menos: str | None = None) -> int:
        return sum(self.cerrar(cuenta, s.id) for s in self.de_cuenta(cuenta) if s.id != menos)

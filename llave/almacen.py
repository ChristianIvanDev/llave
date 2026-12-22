"""Lo que dura poco: sesiones, códigos, intentos. En producción vive en Redis.

Cada operación es atómica. De eso depende que un código sirva una sola vez aunque lleguen dos peticiones juntas.
"""

import threading
import time
from collections.abc import Callable
from typing import Protocol


class Efimero(Protocol):
    def poner(self, clave: str, valor: str, segundos: int) -> None: ...
    def poner_si_falta(self, clave: str, valor: str, segundos: int) -> bool: ...
    def leer(self, clave: str) -> str | None: ...
    def tomar(self, clave: str) -> str | None: ...
    def cambiar(self, clave: str, antes: str, despues: str, segundos: int) -> bool: ...
    def borrar(self, clave: str) -> bool: ...
    def sumar(self, clave: str, segundos: int) -> int: ...
    def agregar(self, clave: str, miembro: str, segundos: int) -> None: ...
    def quitar(self, clave: str, miembro: str) -> None: ...
    def miembros(self, clave: str) -> set[str]: ...


class Memoria:
    """Para las pruebas y la demostración: hace lo mismo que Redis dentro de un solo proceso."""

    def __init__(self, ahora: Callable[[], float] = time.time):
        self._ahora = ahora
        self._datos: dict[str, tuple[object, float]] = {}
        self._candado = threading.RLock()

    def _vivo(self, clave: str):
        valor, vence = self._datos.get(clave, (None, 0))
        if valor is not None and vence <= self._ahora():
            del self._datos[clave]
            return None
        return valor

    def poner(self, clave, valor, segundos):
        with self._candado:
            self._datos[clave] = (valor, self._ahora() + segundos)

    def poner_si_falta(self, clave, valor, segundos):
        with self._candado:
            if self._vivo(clave) is not None:
                return False
            self.poner(clave, valor, segundos)
            return True

    def leer(self, clave):
        with self._candado:
            return self._vivo(clave)

    def tomar(self, clave):
        with self._candado:
            valor = self._vivo(clave)
            self._datos.pop(clave, None)
            return valor

    def cambiar(self, clave, antes, despues, segundos):
        with self._candado:
            if self._vivo(clave) != antes:
                return False
            self.poner(clave, despues, segundos)
            return True

    def borrar(self, clave):
        return self.tomar(clave) is not None

    def sumar(self, clave, segundos):
        with self._candado:
            cuenta = (self._vivo(clave) or 0) + 1
            vence = self._ahora() + segundos if cuenta == 1 else self._datos[clave][1]
            self._datos[clave] = (cuenta, vence)
            return cuenta

    def agregar(self, clave, miembro, segundos):
        with self._candado:
            self.poner(clave, (self._vivo(clave) or frozenset()) | {miembro}, segundos)

    def quitar(self, clave, miembro):
        with self._candado:
            valor, vence = self._datos.get(clave, (frozenset(), 0))
            if resto := valor - {miembro}:
                self._datos[clave] = (resto, vence)
            else:
                self._datos.pop(clave, None)

    def miembros(self, clave):
        with self._candado:
            return set(self._vivo(clave) or ())


class Redis:
    """El cliente debe crearse con decode_responses=True."""

    _CAMBIAR = "if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3]) return 1"
    # INCR y EXPIRE por separado dejarían un contador eterno si el proceso muere en medio.
    _SUMAR = "local n = redis.call('INCR', KEYS[1]) if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end return n"

    def __init__(self, cliente, prefijo: str = "llave:"):
        self._r = cliente
        self._p = prefijo
        self._cambiar = cliente.register_script(self._CAMBIAR)
        self._sumar = cliente.register_script(self._SUMAR)

    def poner(self, clave, valor, segundos):
        self._r.set(self._p + clave, valor, ex=segundos)

    def poner_si_falta(self, clave, valor, segundos):
        return bool(self._r.set(self._p + clave, valor, ex=segundos, nx=True))

    def leer(self, clave):
        return self._r.get(self._p + clave)

    def tomar(self, clave):
        return self._r.getdel(self._p + clave)

    def cambiar(self, clave, antes, despues, segundos):
        return bool(self._cambiar(keys=[self._p + clave], args=[antes, despues, segundos]))

    def borrar(self, clave):
        return bool(self._r.delete(self._p + clave))

    def sumar(self, clave, segundos):
        return int(self._sumar(keys=[self._p + clave], args=[segundos]))

    def agregar(self, clave, miembro, segundos):
        with self._r.pipeline(transaction=True) as t:
            t.sadd(self._p + clave, miembro)
            t.expire(self._p + clave, segundos)
            t.execute()

    def quitar(self, clave, miembro):
        self._r.srem(self._p + clave, miembro)

    def miembros(self, clave):
        return set(self._r.smembers(self._p + clave))

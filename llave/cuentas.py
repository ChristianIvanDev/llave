"""Lo que dura: cuentas, permisos y passkeys. Vive en SQLite."""

import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from . import totp
from .secretos import huella

_ESQUEMA = """
create table if not exists cuenta (
    id text primary key,
    correo text not null unique,
    nombre text not null,
    clave text not null,
    activa integer not null default 1,
    totp text,
    totp_ultimo integer not null default 0
);
create table if not exists respaldo (cuenta text not null references cuenta on delete cascade, huella text not null, primary key (cuenta, huella));
create table if not exists permiso (cuenta text not null references cuenta on delete cascade, app text not null, rol text not null, primary key (cuenta, app, rol));
create table if not exists acuerdo (cuenta text not null references cuenta on delete cascade, app text not null, alcances text not null, primary key (cuenta, app));
create table if not exists passkey (
    id text primary key,
    cuenta text not null references cuenta on delete cascade,
    llave_publica blob not null,
    usos integer not null,
    nombre text not null
);
"""


@dataclass(frozen=True)
class Cuenta:
    id: str
    correo: str
    nombre: str
    activa: bool
    con_totp: bool


class ErrorDeCuenta(ValueError):
    """Se puede mostrar tal cual a quien usa la página."""


def _normal(correo: str) -> str:
    return correo.strip().lower()


class Cuentas:
    def __init__(self, archivo: str, argon: PasswordHasher | None = None):
        self._db = sqlite3.connect(archivo, check_same_thread=False, isolation_level=None)
        self._db.execute("pragma foreign_keys = on")
        self._db.execute("pragma journal_mode = wal")
        self._db.executescript(_ESQUEMA)
        self._candado = threading.Lock()
        self._argon = argon or PasswordHasher()
        # Cada comprobación ocupa 64 MB a propósito. Sin turnos, muchas a la vez se acabarían la memoria.
        self._turnos = threading.BoundedSemaphore(4)
        # Contra esto se compara cuando el correo no existe: así tarda lo mismo y no se sabe quién tiene cuenta.
        self._senuelo = self._argon.hash(secrets.token_urlsafe(16))

    def _filas(self, sql: str, *datos) -> list[tuple]:
        with self._candado:
            return self._db.execute(sql, datos).fetchall()

    def _cambia(self, sql: str, *datos) -> int:
        with self._candado:
            return self._db.execute(sql, datos).rowcount

    def crear(self, correo: str, nombre: str, clave: str) -> Cuenta:
        correo = _normal(correo)
        if "@" not in correo or len(correo) > 254:
            raise ErrorDeCuenta("El correo no es válido.")
        self._revisar_clave(clave)
        id_ = str(uuid.uuid4())
        try:
            self._cambia("insert into cuenta (id, correo, nombre, clave) values (?, ?, ?, ?)", id_, correo, nombre, self._argon.hash(clave))
        except sqlite3.IntegrityError:
            raise ErrorDeCuenta("Ya hay una cuenta con ese correo.") from None
        return self.por_id(id_)

    @staticmethod
    def _revisar_clave(clave: str) -> None:
        # Largo mínimo y nada de reglas raras, como recomienda NIST. El máximo evita que calcular la huella sea un ataque.
        if not 12 <= len(clave) <= 128:
            raise ErrorDeCuenta("La contraseña debe tener entre 12 y 128 caracteres.")

    def _una(self, donde: str, dato: str) -> Cuenta | None:
        filas = self._filas(f"select id, correo, nombre, activa, totp is not null from cuenta where {donde} = ?", dato)  # noqa: S608
        return Cuenta(*filas[0][:3], bool(filas[0][3]), bool(filas[0][4])) if filas else None

    def por_id(self, id_: str) -> Cuenta | None:
        return self._una("id", id_)

    def por_correo(self, correo: str) -> Cuenta | None:
        return self._una("correo", _normal(correo))

    def comprobar_clave(self, correo: str, clave: str) -> Cuenta | None:
        if len(clave) > 128:
            return None
        filas = self._filas("select id, clave from cuenta where correo = ? and activa = 1", _normal(correo))
        id_, guardada = filas[0] if filas else (None, self._senuelo)
        try:
            with self._turnos:
                self._argon.verify(guardada, clave)
        except (VerificationError, InvalidHashError):
            return None
        if id_ is None:
            return None
        if self._argon.check_needs_rehash(guardada):
            self._cambia("update cuenta set clave = ? where id = ? and clave = ?", self._argon.hash(clave), id_, guardada)
        return self.por_id(id_)

    def activar(self, id_: str, activa: bool) -> None:
        self._cambia("update cuenta set activa = ? where id = ?", int(activa), id_)

    # --- Segundo factor ---

    def poner_totp(self, id_: str, secreto: str, contador: int) -> list[str]:
        """Activa el segundo factor y devuelve los códigos de respaldo. Es la única vez que se ven."""
        codigos = [secrets.token_hex(8) for _ in range(8)]
        with self._candado:
            self._db.execute("begin immediate")
            self._db.execute("update cuenta set totp = ?, totp_ultimo = ? where id = ?", (secreto, contador, id_))
            self._db.execute("delete from respaldo where cuenta = ?", (id_,))
            self._db.executemany("insert into respaldo values (?, ?)", [(id_, huella(c)) for c in codigos])
            self._db.execute("commit")
        return codigos

    def comprobar_segundo(self, id_: str, dado: str, ahora: float) -> bool:
        dado = dado.replace(" ", "").replace("-", "").lower()
        filas = self._filas("select totp from cuenta where id = ? and activa = 1 and totp is not null", id_)
        if not filas:
            return False
        contador = totp.contador_valido(filas[0][0], dado, ahora)
        if contador is not None:
            # Cada código sirve una vez. El «menor que» en la misma orden impide que dos peticiones juntas usen el mismo.
            return self._cambia("update cuenta set totp_ultimo = ? where id = ? and totp_ultimo < ?", contador, id_, contador) == 1
        return self._cambia("delete from respaldo where cuenta = ? and huella = ?", id_, huella(dado)) == 1

    # --- Permisos ---

    def dar_permiso(self, id_: str, app: str, rol: str) -> None:
        self._cambia("insert or ignore into permiso values (?, ?, ?)", id_, app, rol)

    def quitar_permisos(self, id_: str, app: str) -> None:
        self._cambia("delete from permiso where cuenta = ? and app = ?", id_, app)

    def roles(self, id_: str, app: str) -> list[str]:
        return [r for (r,) in self._filas("select rol from permiso where cuenta = ? and app = ? order by rol", id_, app)]

    def acordo(self, id_: str, app: str, alcances: set[str]) -> bool:
        filas = self._filas("select alcances from acuerdo where cuenta = ? and app = ?", id_, app)
        return bool(filas) and alcances <= set(filas[0][0].split())

    def acordar(self, id_: str, app: str, alcances: set[str]) -> None:
        self._cambia("insert or replace into acuerdo values (?, ?, ?)", id_, app, " ".join(sorted(alcances)))

    # --- Passkeys ---

    def guardar_passkey(self, cuenta: str, id_: str, llave_publica: bytes, usos: int, nombre: str) -> None:
        self._cambia("insert into passkey values (?, ?, ?, ?, ?)", id_, cuenta, llave_publica, usos, nombre)

    def passkeys(self, cuenta: str) -> list[tuple[str, str]]:
        return self._filas("select id, nombre from passkey where cuenta = ? order by nombre", cuenta)

    def passkey(self, id_: str) -> tuple[str, bytes, int] | None:
        filas = self._filas("select cuenta, llave_publica, usos from passkey where id = ?", id_)
        return filas[0] if filas else None

    def usar_passkey(self, id_: str, antes: int, usos: int) -> bool:
        return self._cambia("update passkey set usos = ? where id = ? and usos = ?", usos, id_, antes) == 1

    def borrar_passkey(self, cuenta: str, id_: str) -> bool:
        return self._cambia("delete from passkey where id = ? and cuenta = ?", id_, cuenta) == 1

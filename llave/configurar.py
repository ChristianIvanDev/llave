"""Arma el servicio con las variables de entorno."""

import json
import os
from pathlib import Path

import redis

from .almacen import Redis
from .claves import Llavero
from .cuentas import Cuentas
from .oauth import App
from .web import armar, crear


def cuentas() -> Cuentas:
    return Cuentas(os.environ.get("LLAVE_DB", "llave.db"))


def apps() -> list[App]:
    return [App.leer(a) for a in json.loads(Path(os.environ.get("LLAVE_APPS", "apps.json")).read_text(encoding="utf-8"))]


def servicio():
    conexion = redis.Redis.from_url(os.environ.get("LLAVE_REDIS", "redis://127.0.0.1:6379/0"), decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
    llavero = Llavero.de_carpeta(Path(os.environ.get("LLAVE_CLAVES", "claves")))
    return crear(armar(os.environ.get("LLAVE_EMISOR", "http://localhost:8000"), apps(), llavero, cuentas(), Redis(conexion)))

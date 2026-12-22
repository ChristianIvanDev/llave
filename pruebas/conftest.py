import os
import uuid

import fakeredis
import pytest
import redis
from apoyo import APPS, CLAVE, EMISOR, Reloj
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from llave.almacen import Memoria, Redis
from llave.claves import Llavero, nueva_pem
from llave.cuentas import Cuentas
from llave.web import armar, crear

PEM = nueva_pem()


@pytest.fixture
def reloj():
    return Reloj()


@pytest.fixture(params=["memoria", "redis"])
def efimero(request, reloj):
    """Cada prueba corre dos veces. Con LLAVE_PRUEBA_REDIS, la segunda usa un Redis de verdad."""
    if request.param == "memoria":
        yield Memoria(reloj)
        return
    url = os.environ.get("LLAVE_PRUEBA_REDIS")
    cliente = redis.Redis.from_url(url, decode_responses=True) if url else fakeredis.FakeRedis(decode_responses=True)
    prefijo = f"prueba:{uuid.uuid4()}:"
    yield Redis(cliente, prefijo)
    for clave in cliente.scan_iter(f"{prefijo}*"):
        cliente.delete(clave)


@pytest.fixture
def cuentas(tmp_path):
    return Cuentas(str(tmp_path / "llave.db"), PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))


@pytest.fixture
def x(cuentas, efimero, reloj):
    return armar(EMISOR, APPS, Llavero([PEM]), cuentas, efimero, reloj)


@pytest.fixture
def ana(cuentas):
    c = cuentas.crear("ana@ejemplo.mx", "Ana", CLAVE)
    cuentas.dar_permiso(c.id, "almacen", "capturista")
    return c


@pytest.fixture
def api(x):
    return crear(x)


@pytest.fixture
def navegador(api):
    return TestClient(api, base_url=EMISOR, headers={"origin": EMISOR}, follow_redirects=False)

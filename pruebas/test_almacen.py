from concurrent.futures import ThreadPoolExecutor

import fakeredis

from llave.almacen import Memoria, Redis


def test_poner_leer_tomar(efimero):
    efimero.poner("a", "1", 60)
    assert efimero.leer("a") == "1"
    assert efimero.tomar("a") == "1"
    assert efimero.tomar("a") is None and efimero.leer("a") is None


def test_poner_si_falta(efimero):
    assert efimero.poner_si_falta("a", "1", 60)
    assert not efimero.poner_si_falta("a", "2", 60)
    assert efimero.leer("a") == "1"


def test_cambiar_solo_si_sigue_igual(efimero):
    assert not efimero.cambiar("a", "1", "2", 60)
    efimero.poner("a", "1", 60)
    assert efimero.cambiar("a", "1", "2", 60)
    assert not efimero.cambiar("a", "1", "3", 60)
    assert efimero.leer("a") == "2"


def test_conjuntos(efimero):
    efimero.agregar("c", "x", 60)
    efimero.agregar("c", "y", 60)
    efimero.quitar("c", "x")
    efimero.quitar("c", "no-estaba")
    assert efimero.miembros("c") == {"y"}
    assert efimero.miembros("nada") == set()


def test_un_solo_ganador_con_muchos_a_la_vez(efimero):
    efimero.poner("ficha", "1", 60)
    efimero.poner("relevo", "a", 60)
    with ThreadPoolExecutor(16) as hilos:
        assert sum(v is not None for v in hilos.map(lambda _: efimero.tomar("ficha"), range(64))) == 1
        assert sum(hilos.map(lambda i: efimero.poner_si_falta("uno", str(i), 60), range(64))) == 1
        assert sum(hilos.map(lambda i: efimero.cambiar("relevo", "a", f"b{i}", 60), range(64))) == 1
        assert sorted(hilos.map(lambda _: efimero.sumar("cuenta", 60), range(64))) == list(range(1, 65))


def test_en_memoria_todo_vence(reloj):
    m = Memoria(reloj)
    m.poner("a", "1", 10)
    m.sumar("n", 10)
    reloj.t += 9
    assert m.leer("a") == "1" and m.sumar("n", 10) == 2
    reloj.t += 1
    assert m.leer("a") is None
    assert m.sumar("n", 10) == 1, "contar más no alarga la espera"


def test_en_redis_nada_se_queda_para_siempre():
    cliente = fakeredis.FakeRedis(decode_responses=True)
    r = Redis(cliente)
    r.poner("a", "1", 60)
    r.poner_si_falta("b", "1", 60)
    r.cambiar("a", "1", "2", 60)
    r.agregar("c", "x", 60)
    r.sumar("d", 60)
    r.sumar("d", 60)
    claves = cliente.keys("*")
    assert len(claves) == 4
    assert all(0 < cliente.ttl(k) <= 60 for k in claves)

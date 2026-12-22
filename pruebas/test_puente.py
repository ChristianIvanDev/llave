import json

import puente
import pytest


@pytest.mark.parametrize("cual", puente.ATAQUES)
def test_cada_ataque_falla_con_la_defensa_y_entra_sin_ella(cual):
    con, sin = (json.loads(puente.atacar(cual, d)) for d in (True, False))
    assert not con["entro"] and sin["entro"], "si entrara igual, la página no demostraría nada"
    assert con["pasos"] != sin["pasos"]
    assert not json.loads(puente.atacar(cual, True))["entro"], "quitar la defensa no la deja quitada"


def test_recorrido():
    d = puente.Demo()
    e = json.loads(d.estado())
    assert not e["dentro"] and [s["nombre"] for s in e["sesiones"]] == ["Teléfono"]
    assert not d.abrir("computadora", "almacen")
    assert d.con_clave("otra cosa muy larga") and not d.con_clave(puente.CLAVE)
    assert d.con_codigo("000000") and not d.con_codigo(json.loads(d.telefono())["codigo"])
    assert d.abrir("computadora", "almacen") and d.abrir("computadora", "reportes"), "la segunda ya no pide nada"
    assert d.renovar("telefono", "almacen")
    e = json.loads(d.estado())
    assert d.cerrar(next(s["id"] for s in e["sesiones"] if not s["actual"]))
    assert not d.renovar("telefono", "almacen") and d.renovar("computadora", "almacen")
    e = json.loads(d.estado())
    assert len(e["sesiones"]) == 1
    assert [a["abierta"] for a in e["apps"]] == [True, True, False, False]

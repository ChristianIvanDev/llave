from concurrent.futures import ThreadPoolExecutor

import pytest
from apoyo import CLAVE

from llave import totp
from llave.cuentas import ErrorDeCuenta
from llave.entrada import DemasiadosIntentos, NoEntra
from llave.sesiones import MAXIMO, SIN_USO


@pytest.mark.parametrize("t,esperado", [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130")])
def test_totp_da_los_valores_del_rfc_6238(t, esperado):
    assert totp.codigo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", t // 30, 8) == esperado


def test_totp_acepta_un_paso_de_diferencia_y_nada_mas():
    s = totp.nuevo_secreto()
    aceptados = [d for d in range(-3, 4) if totp.contador_valido(s, totp.codigo(s, 1000 + d), 1000 * 30) == 1000 + d]
    assert aceptados == [-1, 0, 1]
    for malo in ("", "12345", "1234567", "abcdef", "１２３４５６"):
        assert totp.contador_valido(s, malo, 30000) is None


def test_entra_y_la_clave_no_se_guarda(x, ana, tmp_path):
    r = x.entrada.con_clave(" ANA@ejemplo.mx ", CLAVE, "1.1.1.1", "Firefox")
    assert x.sesiones.de_cookie(r.cookie).cuenta == ana.id
    guardado = b"".join(a.read_bytes() for a in tmp_path.glob("llave.db*"))
    assert CLAVE.encode() not in guardado and b"$argon2id$" in guardado


def test_no_dice_si_el_correo_existe(x, ana):
    mensajes = set()
    for correo in ("ana@ejemplo.mx", "nadie@ejemplo.mx"):
        with pytest.raises(NoEntra) as e:
            x.entrada.con_clave(correo, "otra contraseña larga", "1.1.1.1", "")
        mensajes.add(str(e.value))
    assert len(mensajes) == 1


def test_con_correo_que_no_existe_hace_el_mismo_trabajo(x, ana, monkeypatch):
    vistas = []
    real = x.cuentas._argon.verify
    monkeypatch.setattr(type(x.cuentas._argon), "verify", lambda _, h, c: vistas.append(h) or real(h, c))
    assert x.cuentas.comprobar_clave("nadie@ejemplo.mx", CLAVE) is None
    assert len(vistas) == 1 and vistas[0].startswith("$argon2id$"), "compara contra una huella de verdad"


def test_frena_a_quien_adivina_aunque_mande_todo_junto(x, ana):
    def probar(_):
        try:
            x.entrada.con_clave("ana@ejemplo.mx", "no es la contraseña", "6.6.6.6", "")
        except DemasiadosIntentos:
            return "frenado"
        except NoEntra:
            return "probado"

    with ThreadPoolExecutor(12) as hilos:
        r = list(hilos.map(probar, range(40)))
    assert r.count("probado") == 5
    with pytest.raises(DemasiadosIntentos):
        x.entrada.con_clave("ana@ejemplo.mx", CLAVE, "6.6.6.6", "")
    # Ana entra desde su red: nadie la deja afuera con intentos ajenos.
    assert x.entrada.con_clave("ana@ejemplo.mx", CLAVE, "1.1.1.1", "").cookie


def test_frena_a_quien_prueba_muchas_cuentas_desde_una_red(x):
    for i in range(50):
        with pytest.raises(NoEntra) as e:
            x.entrada.con_clave(f"p{i}@ejemplo.mx", "contraseña común", "6.6.6.6", "")
        assert not isinstance(e.value, DemasiadosIntentos)
    with pytest.raises(DemasiadosIntentos):
        x.entrada.con_clave("p99@ejemplo.mx", "contraseña común", "6.6.6.6", "")


def test_cuentas_rechaza_lo_que_no_sirve(cuentas, ana):
    for correo, clave in (("ana@ejemplo.mx", CLAVE), ("ANA@EJEMPLO.MX", CLAVE), ("sin-arroba", CLAVE), ("b@b.mx", "corta"), ("b@b.mx", "x" * 129)):
        with pytest.raises(ErrorDeCuenta):
            cuentas.crear(correo, "X", clave)


def _con_totp(x, ana, reloj):
    s = totp.nuevo_secreto()
    respaldo = x.cuentas.poner_totp(ana.id, s, int(reloj()) // 30)
    reloj.t += 30
    return s, respaldo


def _pendiente(x, red="1.1.1.1"):
    r = x.entrada.con_clave("ana@ejemplo.mx", CLAVE, red, "")
    assert r.cookie is None, "la contraseña sola no abre sesión"
    return r.pendiente


def test_segundo_factor(x, ana, reloj):
    s, _ = _con_totp(x, ana, reloj)
    p = _pendiente(x)
    assert x.sesiones.de_cookie(p) is None
    cookie = x.entrada.con_segundo(p, totp.codigo(s, int(reloj()) // 30), "").cookie
    assert x.sesiones.de_cookie(cookie).metodos == ("pwd", "otp", "mfa")
    with pytest.raises(NoEntra):
        x.entrada.con_segundo(p, totp.codigo(s, int(reloj()) // 30 + 1), "")


def test_un_codigo_visto_por_encima_del_hombro_no_sirve_otra_vez(x, ana, reloj):
    s, _ = _con_totp(x, ana, reloj)
    codigo = totp.codigo(s, int(reloj()) // 30)
    pendientes = [_pendiente(x) for _ in range(8)]

    def usar(p):
        try:
            return bool(x.entrada.con_segundo(p, codigo, "").cookie)
        except NoEntra:
            return False

    with ThreadPoolExecutor(8) as hilos:
        assert sum(hilos.map(usar, pendientes)) == 1


def test_el_respaldo_sirve_una_vez(x, ana, reloj):
    _, respaldo = _con_totp(x, ana, reloj)
    assert x.entrada.con_segundo(_pendiente(x), respaldo[0].upper(), "").cookie
    with pytest.raises(NoEntra):
        x.entrada.con_segundo(_pendiente(x), respaldo[0], "")
    assert x.entrada.con_segundo(_pendiente(x), respaldo[1], "").cookie


def test_no_se_adivina_el_segundo_factor_empezando_de_nuevo(x, ana, reloj):
    _con_totp(x, ana, reloj)
    probados = 0
    for i in range(10):
        p = _pendiente(x, f"6.6.6.{i}")
        for _ in range(6):
            try:
                x.entrada.con_segundo(p, "000000", "")
            except DemasiadosIntentos:
                break
            except NoEntra:
                probados += 1
    assert probados == 20


def test_cuenta_desactivada(x, ana, reloj):
    s, _ = _con_totp(x, ana, reloj)
    p = _pendiente(x)
    x.cuentas.activar(ana.id, False)
    with pytest.raises(NoEntra):
        x.entrada.con_segundo(p, totp.codigo(s, int(reloj()) // 30), "")
    with pytest.raises(NoEntra):
        x.entrada.con_clave("ana@ejemplo.mx", CLAVE, "1.1.1.1", "")


# --- Sesiones ---


def test_ver_y_cerrar_a_distancia(x, ana):
    telefono, compu = (x.sesiones.abrir(ana.id, ("pwd",), n) for n in ("Teléfono", "Computadora"))
    s = x.sesiones.de_cookie(telefono)
    assert {v.navegador for v in x.sesiones.de_cuenta(ana.id)} == {"Teléfono", "Computadora"}
    assert telefono not in str(x.sesiones.de_cuenta(ana.id)), "la lista no revela con qué se entra"
    assert x.sesiones.de_cookie(s.id) is None
    assert not x.sesiones.cerrar("otra-cuenta", s.id)
    assert x.sesiones.cerrar(ana.id, s.id)
    assert x.sesiones.de_cookie(telefono) is None and x.sesiones.de_cookie(compu)


def test_cerrar_las_demas(x, ana):
    mia = x.sesiones.abrir(ana.id, ("pwd",), "")
    for _ in range(3):
        x.sesiones.abrir(ana.id, ("pwd",), "")
    assert x.sesiones.cerrar_todas(ana.id, menos=x.sesiones.de_cookie(mia).id) == 3
    assert len(x.sesiones.de_cuenta(ana.id)) == 1


def test_una_sesion_cerrada_no_revive(x, ana, reloj, monkeypatch):
    cookie = x.sesiones.abrir(ana.id, ("pwd",), "")
    reloj.t += 120
    real = x.efimero.cambiar

    def cerrar_en_medio(*a):
        x.sesiones.cerrar(ana.id, x.sesiones.de_cuenta(ana.id)[0].id)
        return real(*a)

    monkeypatch.setattr(x.efimero, "cambiar", cerrar_en_medio)
    assert x.sesiones.de_cookie(cookie) is None
    assert x.sesiones.de_cookie(cookie) is None


def test_limite_de_doce_horas_aunque_se_use(x, ana, reloj):
    cookie = x.sesiones.abrir(ana.id, ("pwd",), "")
    for _ in range(MAXIMO // 3600 - 1):
        reloj.t += 3600
        assert x.sesiones.de_cookie(cookie)
    reloj.t += 3600
    assert x.sesiones.de_cookie(cookie) is None


@pytest.mark.parametrize("efimero", ["memoria"], indirect=True)
def test_dos_horas_sin_usar(x, ana, reloj):
    cookie = x.sesiones.abrir(ana.id, ("pwd",), "")
    reloj.t += SIN_USO
    assert x.sesiones.de_cookie(cookie) is None

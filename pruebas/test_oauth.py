import base64
import json
from concurrent.futures import ThreadPoolExecutor

import jwt
import pytest
from apoyo import EMISOR, REGRESO, SECRETO, VERIFICADOR, canjear, con_codigo, de_url, pedido
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from llave.claves import Llavero, nueva_pem
from llave.oauth import VIDA_ACCESO, VIDA_CODIGO, App, ErrorConRegreso, ErrorOAuth, PedidoFalso
from llave.verificar import PermisoInvalido, Verificador


def leer(x, ficha, audiencia, tipo="at+jwt"):
    return Verificador(EMISOR, audiencia, {"keys": x.oauth.llavero.publicas}, tipo, x.ahora).comprobar(ficha)


def test_camino_completo(x, ana):
    codigo, _ = con_codigo(x, ana)
    r = canjear(x, codigo)
    identidad = leer(x, r["id_token"], "almacen", "JWT")
    assert identidad["sub"] == ana.id and identidad["nonce"] == "nonce-1" and identidad["name"] == "Ana" and identidad["amr"] == ["pwd"]
    assert "email" not in identidad, "no se pidió"
    acceso = leer(x, r["access_token"], "api-almacen")
    assert acceso["roles"] == ["capturista"] and acceso["client_id"] == "almacen"
    assert x.oauth.quien_es(r["access_token"]) == {"sub": ana.id, "name": "Ana"}
    r2 = x.oauth.renovar(x.oauth.apps["almacen"], r["refresh_token"])
    assert r2["refresh_token"] != r["refresh_token"] and leer(x, r2["access_token"], "api-almacen")


# --- Pedidos falsos ---


@pytest.mark.parametrize(
    "regreso",
    [
        "https://malo.test/regreso",
        REGRESO + "/",
        REGRESO + "?a=1",
        REGRESO + "/../../otro",
        "https://almacen.test.malo.test/regreso",
        "https://almacen.test@malo.test/regreso",
        "http://almacen.test/regreso",
        "HTTPS://ALMACEN.TEST/regreso",
        "https://reportes.test/regreso",
        "",
        None,
    ],
)
def test_nunca_regresa_a_una_direccion_que_no_es(x, regreso):
    with pytest.raises(PedidoFalso):
        x.oauth.revisar_pedido(pedido(redirect_uri=regreso))


def test_aplicacion_desconocida(x):
    with pytest.raises(PedidoFalso):
        x.oauth.revisar_pedido(pedido(client_id="nadie"))


@pytest.mark.parametrize(
    "cambio,error",
    [
        ({"code_challenge": None}, "invalid_request"),
        ({"code_challenge": "corto"}, "invalid_request"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge_method": None}, "invalid_request"),
        ({"state": None}, "invalid_request"),
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"response_type": "code id_token"}, "unsupported_response_type"),
        ({"scope": "openid admin"}, "invalid_scope"),
        ({"scope": "profile"}, "invalid_scope"),
        ({"prompt": "otro"}, "invalid_request"),
    ],
)
def test_pedidos_mal_hechos(x, cambio, error):
    with pytest.raises(ErrorConRegreso) as e:
        x.oauth.revisar_pedido(pedido(**cambio))
    d = de_url(e.value.regreso)
    assert e.value.regreso.startswith(REGRESO + "?") and d["error"] == error and d["iss"] == EMISOR and "code" not in d


def test_una_app_no_pide_mas_de_lo_suyo(x):
    with pytest.raises(ErrorConRegreso):
        x.oauth.revisar_pedido(pedido(client_id="reportes", redirect_uri="https://reportes.test/regreso", scope="openid roles"))


def test_sin_permiso_no_hay_codigo(x, cuentas):
    beto = cuentas.crear("beto@ejemplo.mx", "Beto", "una contraseña larga")
    s = x.sesiones.de_cookie(x.sesiones.abrir(beto.id, ("pwd",), ""))
    assert de_url(x.oauth.dar_codigo(x.oauth.revisar_pedido(pedido()), s)) == {"error": "access_denied", "state": "estado-1", "iss": EMISOR}


# --- Códigos robados ---


def test_codigo_robado_sin_verificador_no_sirve_ni_estorba(x, ana):
    codigo, _ = con_codigo(x, ana)
    for malo in ("x" * 43, "", "v" * 42, "v" * 129):
        with pytest.raises(ErrorOAuth):
            canjear(x, codigo, verificador=malo)
    with pytest.raises(ErrorOAuth):
        canjear(x, codigo, app="reportes")
    with pytest.raises(ErrorOAuth):
        canjear(x, codigo, regreso="https://malo.test/")
    assert canjear(x, codigo)["access_token"], "la persona verdadera sigue pudiendo entrar"


def test_codigo_usado_dos_veces_anula_todo(x, ana):
    codigo, _ = con_codigo(x, ana)
    r = canjear(x, codigo)
    with pytest.raises(ErrorOAuth):
        canjear(x, codigo)
    with pytest.raises(ErrorOAuth):
        x.oauth.renovar(x.oauth.apps["almacen"], r["refresh_token"])
    assert x.oauth.quien_es(r["access_token"]) is None


def _a_la_vez(funcion, veces=12):
    def una(_):
        try:
            return funcion()
        except ErrorOAuth:
            return None

    with ThreadPoolExecutor(veces) as hilos:
        return [r for r in hilos.map(una, range(veces)) if r]


def test_doce_canjes_a_la_vez(x, ana):
    for _ in range(15):
        codigo, _ = con_codigo(x, ana)
        buenos = _a_la_vez(lambda c=codigo: canjear(x, c))
        assert len(buenos) <= 1
        for r in buenos:
            assert x.oauth.quien_es(r["access_token"]) is None, "hubo repetidos: nada queda vivo"


def test_el_segundo_canje_en_el_peor_momento(x, ana, monkeypatch):
    """El segundo canje llega cuando el primero ya marcó el código pero aún no guarda la familia."""
    codigo, _ = con_codigo(x, ana)
    real = x.efimero.poner

    def poner(clave, valor, segundos):
        if clave.startswith("familia:"):
            monkeypatch.setattr(x.efimero, "poner", real)
            with pytest.raises(ErrorOAuth):
                canjear(x, codigo)
        real(clave, valor, segundos)

    monkeypatch.setattr(x.efimero, "poner", poner)
    with pytest.raises(ErrorOAuth):
        canjear(x, codigo)


@pytest.mark.parametrize("efimero", ["memoria"], indirect=True)
def test_el_codigo_dura_un_minuto(x, ana, reloj):
    codigo, _ = con_codigo(x, ana)
    reloj.t += VIDA_CODIGO
    with pytest.raises(ErrorOAuth):
        canjear(x, codigo)


# --- Renovación ---


def test_ficha_reusada_anula_la_familia_entera(x, ana):
    almacen = x.oauth.apps["almacen"]
    codigo, cookie = con_codigo(x, ana)
    r1 = canjear(x, codigo)
    r2 = x.oauth.renovar(almacen, r1["refresh_token"])
    with pytest.raises(ErrorOAuth):
        x.oauth.renovar(almacen, r1["refresh_token"])
    with pytest.raises(ErrorOAuth):
        x.oauth.renovar(almacen, r2["refresh_token"])
    assert x.sesiones.de_cookie(cookie), "solo cae esa aplicación; la sesión sigue"


def test_doce_renovaciones_a_la_vez(x, ana):
    almacen = x.oauth.apps["almacen"]
    for _ in range(15):
        ficha = canjear(x, con_codigo(x, ana)[0])["refresh_token"]
        buenos = _a_la_vez(lambda f=ficha: x.oauth.renovar(almacen, f))
        assert len(buenos) <= 1
        for r in buenos:
            with pytest.raises(ErrorOAuth):
                x.oauth.renovar(almacen, r["refresh_token"])


def test_la_ficha_de_una_app_no_sirve_en_otra(x, ana):
    x.cuentas.dar_permiso(ana.id, "reportes", "lector")
    ficha = canjear(x, con_codigo(x, ana)[0])["refresh_token"]
    with pytest.raises(ErrorOAuth):
        x.oauth.renovar(x.oauth.apps["reportes"], ficha)
    x.oauth.revocar(x.oauth.apps["reportes"], ficha)
    assert x.oauth.renovar(x.oauth.apps["almacen"], ficha)


@pytest.mark.parametrize("que", ["sesion", "cuenta", "permiso", "revocar"])
def test_lo_que_se_cierra_queda_cerrado(x, ana, que):
    almacen = x.oauth.apps["almacen"]
    codigo, cookie = con_codigo(x, ana)
    r = canjear(x, codigo)
    if que == "sesion":
        x.sesiones.cerrar(ana.id, x.sesiones.de_cookie(cookie).id)
    elif que == "cuenta":
        x.cuentas.activar(ana.id, False)
    elif que == "permiso":
        x.cuentas.quitar_permisos(ana.id, "almacen")
    else:
        x.oauth.revocar(almacen, r["refresh_token"])
    assert x.oauth.quien_es(r["access_token"]) is None
    with pytest.raises(ErrorOAuth):
        x.oauth.renovar(almacen, r["refresh_token"])


def test_saber_el_numero_de_familia_no_alcanza_para_revocar(x, ana):
    almacen = x.oauth.apps["almacen"]
    ficha = canjear(x, con_codigo(x, ana)[0])["refresh_token"]
    x.oauth.revocar(almacen, ficha.split(".")[0] + ".inventado")
    assert x.oauth.renovar(almacen, ficha)


def test_los_roles_nuevos_llegan_al_renovar(x, ana):
    r = canjear(x, con_codigo(x, ana)[0])
    x.cuentas.dar_permiso(ana.id, "almacen", "supervisor")
    r = x.oauth.renovar(x.oauth.apps["almacen"], r["refresh_token"])
    assert leer(x, r["access_token"], "api-almacen")["roles"] == ["capturista", "supervisor"]


# --- Permisos falsificados ---


def _b64(d):
    return base64.urlsafe_b64encode(d if isinstance(d, bytes) else json.dumps(d).encode()).rstrip(b"=").decode()


def _falsos(x, bueno):
    cabeza, cuerpo, firma = bueno.split(".")
    datos = json.loads(base64.urlsafe_b64decode(cuerpo + "=="))
    c = jwt.get_unverified_header(bueno)
    jefe = datos | {"roles": ["admin"]}
    otra = ec.generate_private_key(ec.SECP256R1())
    publica = x.oauth.llavero.publicas[0]
    return {
        "roles cambiados": f"{cabeza}.{_b64(jefe)}.{firma}",
        "sin firma": f"{_b64(c | {'alg': 'none'})}.{_b64(jefe)}.",
        "firma vacía": f"{cabeza}.{_b64(jefe)}.",
        "firma en ceros": f"{cabeza}.{_b64(jefe)}.{_b64(bytes(64))}",
        "llave pública como secreto": jwt.encode(jefe, publica["x"].ljust(64, "="), "HS256", headers=c | {"alg": "HS256"}),
        "otra llave, mismo nombre": jwt.encode(jefe, otra, "ES256", headers=c),
        "otra llave, otro nombre": jwt.encode(jefe, otra, "ES256", headers=c | {"kid": "otra"}),
        "llave incluida en la cabeza": jwt.encode(jefe, otra, "ES256", headers=c | {"jwk": publica}),
        "RSA": jwt.encode(jefe, rsa.generate_private_key(65537, 2048), "RS256", headers=c | {"alg": "RS256"}),
        "basura": "a.b.c",
        "vacío": "",
    }


def test_permisos_falsificados(x, ana):
    r = canjear(x, con_codigo(x, ana)[0])
    assert leer(x, r["access_token"], "api-almacen")
    for nombre, falso in _falsos(x, r["access_token"]).items():
        with pytest.raises(PermisoInvalido):
            leer(x, falso, "api-almacen")
            pytest.fail(nombre)
        assert x.oauth.quien_es(falso) is None


def test_un_permiso_no_sirve_donde_no_es(x, ana, reloj):
    r = canjear(x, con_codigo(x, ana)[0])
    with pytest.raises(PermisoInvalido):
        leer(x, r["access_token"], "api-reportes")
    with pytest.raises(PermisoInvalido):
        leer(x, r["id_token"], "almacen")  # una identificación no es un permiso de acceso
    with pytest.raises(PermisoInvalido):
        Verificador("https://otro.test", "api-almacen", {"keys": x.oauth.llavero.publicas}, ahora=reloj).comprobar(r["access_token"])
    reloj.t += VIDA_ACCESO
    with pytest.raises(PermisoInvalido):
        leer(x, r["access_token"], "api-almacen")


def test_relevo_de_llaves(x, ana, reloj):
    vieja, nueva = nueva_pem(), nueva_pem()
    antes = Llavero([vieja])
    despues = Llavero([vieja, nueva])
    datos = {"iss": EMISOR, "aud": "a", "sub": "1", "iat": 1, "exp": int(reloj()) + 60}
    v = Verificador(EMISOR, "a", {"keys": despues.publicas}, ahora=reloj)
    assert v.comprobar(antes.firmar(datos, "at+jwt")) and v.comprobar(despues.firmar(datos, "at+jwt"))
    with pytest.raises(PermisoInvalido):
        Verificador(EMISOR, "a", {"keys": antes.publicas}, ahora=reloj).comprobar(despues.firmar(datos, "at+jwt"))
    assert "d" not in str([list(k) for k in despues.publicas]).split("'"), "no se publica la parte privada"


# --- Aplicaciones con secreto ---


def test_autenticar_aplicacion(x):
    assert x.oauth.autenticar_app("reportes", SECRETO).id == "reportes"
    assert x.oauth.autenticar_app("almacen", None).id == "almacen"
    for id_, secreto in (("reportes", None), ("reportes", "otro"), ("almacen", "algo"), ("nadie", None)):
        with pytest.raises(ErrorOAuth):
            x.oauth.autenticar_app(id_, secreto)


def test_examinar(x, ana):
    x.cuentas.dar_permiso(ana.id, "reportes", "lector")
    reportes = x.oauth.apps["reportes"]
    regreso = "https://reportes.test/regreso"
    codigo, cookie = con_codigo(x, ana, client_id="reportes", redirect_uri=regreso, scope="openid email")
    r = canjear(x, codigo, "reportes", regreso)
    assert x.oauth.examinar(reportes, r["access_token"])["active"]
    ajeno = canjear(x, con_codigo(x, ana)[0])["access_token"]
    assert x.oauth.examinar(reportes, ajeno) == {"active": False}
    x.sesiones.cerrar(ana.id, x.sesiones.de_cookie(cookie).id)
    assert x.oauth.examinar(reportes, r["access_token"]) == {"active": False}
    with pytest.raises(ErrorOAuth):
        x.oauth.examinar(x.oauth.apps["almacen"], ajeno)


@pytest.mark.parametrize("regreso", ["http://almacen.test/", "https://*.almacen.test/", "https://almacen.test/#x", "javascript:alert(1)", "/regreso"])
def test_no_se_registran_regresos_peligrosos(regreso):
    with pytest.raises(ValueError):
        App.leer({"id": "a", "nombre": "A", "regresos": [regreso], "audiencia": "a"})


def test_verificador_es_el_del_rfc_7636():
    from llave.secretos import reto_pkce

    assert reto_pkce("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    assert len(VERIFICADOR) == 43

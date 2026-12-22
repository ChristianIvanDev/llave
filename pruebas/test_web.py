import re

import jwt
import pytest
from apoyo import CLAVE, EMISOR, REGRESO, SECRETO, VERIFICADOR, Dispositivo, de_url, pedido
from fastapi.testclient import TestClient

from llave import totp
from llave.web import COOKIE, RECIENTE, armar, equipo


def entrar(n, **mas):
    return n.post("/entrar", data={"correo": "ana@ejemplo.mx", "clave": CLAVE, **mas})


def oculto(html, nombre):
    return re.search(rf'name="{nombre}" value="([^"]*)"', html)[1]


def canje(n, codigo, **mas):
    d = {"grant_type": "authorization_code", "client_id": "almacen", "code": codigo, "redirect_uri": REGRESO, "code_verifier": VERIFICADOR}
    return n.post("/token", data=d | mas)


def test_camino_completo_por_la_web(navegador, ana):
    n = navegador
    r = n.get("/autorizar", params=pedido())
    assert r.status_code == 303 and r.headers["location"].startswith("/entrar?pedido=")
    html = n.get(r.headers["location"]).text
    assert "Entra para seguir a Almacén" in html
    r = entrar(n, pedido=oculto(html, "pedido"))
    html = n.get(r.headers["location"]).text
    assert "Ver tu nombre" in html and "Ver tu correo" not in html
    r = n.post("/permitir", data={"pedido": oculto(html, "pedido"), "decide": "si"})
    d = de_url(r.headers["location"])
    assert d["state"] == "estado-1" and d["iss"] == EMISOR
    assert n.post("/permitir", data={"pedido": oculto(html, "pedido"), "decide": "si"}).status_code == 400, "una vez"
    fichas = canje(n, d["code"]).json()
    assert n.get("/quien", headers={"authorization": f"Bearer {fichas['access_token']}"}).json()["name"] == "Ana"
    # La segunda vez ya no pregunta nada.
    r = n.get("/autorizar", params=pedido())
    assert "code" in de_url(r.headers["location"])
    # Al salir, la aplicación ya no renueva.
    n.post("/salir")
    r = n.post("/token", data={"grant_type": "refresh_token", "client_id": "almacen", "refresh_token": fichas["refresh_token"]})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_no_permitir(navegador, ana):
    entrar(navegador)
    html = navegador.get("/autorizar", params=pedido()).text
    r = navegador.post("/permitir", data={"pedido": oculto(html, "pedido"), "decide": "no"})
    assert de_url(r.headers["location"])["error"] == "access_denied"
    assert "¿Dejas que" in navegador.get("/autorizar", params=pedido()).text


def test_prompt(navegador, ana, reloj):
    assert de_url(navegador.get("/autorizar", params=pedido(prompt="none")).headers["location"])["error"] == "login_required"
    entrar(navegador)
    assert de_url(navegador.get("/autorizar", params=pedido(prompt="none")).headers["location"])["error"] == "consent_required"
    reloj.t += 60
    r = navegador.get("/autorizar", params=pedido(prompt="login"))
    assert r.headers["location"].startswith("/entrar"), "pide entrar aunque haya sesión"
    r = entrar(navegador, pedido=de_url(r.headers["location"])["pedido"])
    assert "¿Dejas que" in navegador.get(r.headers["location"]).text


def test_un_pedido_falso_no_redirige(navegador):
    r = navegador.get("/autorizar", params=pedido(redirect_uri="https://malo.test/"))
    assert r.status_code == 400 and "location" not in r.headers and "malo.test" not in r.text
    r = navegador.get("/autorizar", params=[*pedido().items(), ("scope", "openid")])
    assert r.status_code == 400 and "location" not in r.headers


@pytest.mark.parametrize("origen", ["https://malo.test", "null", None])
@pytest.mark.parametrize("ruta", ["/entrar", "/permitir", "/salir", "/cuenta/sesiones/cerrar-otras", "/cuenta/segundo/empezar", "/passkey/opciones"])
def test_otro_sitio_no_puede_mandar_formularios(api, navegador, ana, ruta, origen):
    entrar(navegador)
    n = TestClient(api, base_url=EMISOR, cookies=dict(navegador.cookies), headers={"origin": origen} if origen else {}, follow_redirects=False)
    assert n.post(ruta, data={"correo": "ana@ejemplo.mx", "clave": CLAVE}).status_code == 403
    sin_cookie = TestClient(api, base_url=EMISOR, headers={"origin": origen} if origen else {}, follow_redirects=False)
    assert sin_cookie.post(ruta, data={"correo": "ana@ejemplo.mx", "clave": CLAVE}).status_code == 403
    assert navegador.get("/cuenta").status_code == 200


def test_la_cookie(navegador, ana):
    c = entrar(navegador).headers["set-cookie"].lower()
    assert c.startswith("__host-llave=") and all(p in c for p in ("httponly", "secure", "samesite=lax", "path=/")) and "domain" not in c


def test_no_se_puede_imponer_una_sesion(api, navegador, ana, x):
    navegador.cookies.set(COOKIE, "elegida-por-el-atacante", domain="llave.test", path="/")
    nueva = re.search(r"__Host-llave=([^;]+)", entrar(navegador).headers["set-cookie"])[1]
    assert nueva != "elegida-por-el-atacante"
    assert x.sesiones.de_cookie("elegida-por-el-atacante") is None


def test_volver_a_entrar_cierra_la_anterior(navegador, ana, x):
    entrar(navegador)
    entrar(navegador)
    assert len(x.sesiones.de_cuenta(ana.id)) == 1


def test_cerrar_una_sesion_ajena(navegador, ana, cuentas, x):
    beto = cuentas.crear("beto@ejemplo.mx", "Beto", CLAVE)
    cookie = x.sesiones.abrir(beto.id, ("pwd",), "")
    entrar(navegador)
    assert navegador.post("/cuenta/sesiones/cerrar", data={"sesion": x.sesiones.de_cookie(cookie).id}).status_code == 404
    assert x.sesiones.de_cookie(cookie)


def test_nada_escrito_por_alguien_se_vuelve_codigo(navegador, ana, x):
    malo = '"><script>alert(1)</script>'
    assert "<script>alert" not in navegador.post("/entrar", data={"correo": malo, "clave": CLAVE, "pedido": malo}).text
    navegador.headers["user-agent"] = malo
    entrar(navegador)
    html = navegador.get("/cuenta").text
    assert "<script>alert" not in html and "&lt;script&gt;" in html


@pytest.mark.parametrize(
    "navegador_,nombre",
    [
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36", "Chrome en Windows"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0", "Edge en Windows"),
        ("Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36", "Chrome en Android"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 Version/26.0 Mobile/15E148 Safari/604.1", "Safari en iPhone"),
        ("algo raro", "algo raro"),
    ],
)
def test_nombre_del_equipo(navegador_, nombre):
    assert equipo(navegador_) == nombre


def test_cabeceras(navegador):
    r = navegador.get("/entrar")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "unsafe" not in csp
    assert r.headers["cache-control"] == "no-store" and r.headers["x-frame-options"] == "DENY" and "max-age" in r.headers["strict-transport-security"]
    assert "<style" not in r.text and " style=" not in r.text


def test_otras_paginas_no_leen_respuestas(navegador):
    bueno = navegador.post("/token", headers={"origin": "https://almacen.test"})
    assert bueno.headers["access-control-allow-origin"] == "https://almacen.test"
    assert "access-control-allow-credentials" not in bueno.headers
    for origen in ("https://malo.test", "https://reportes.test", "null"):
        assert "access-control-allow-origin" not in navegador.post("/token", headers={"origin": origen}).headers


def test_cuerpos_enormes(navegador):
    assert navegador.post("/entrar", data={"correo": "a" * 40_000}).status_code == 413
    assert navegador.post("/token", content=iter([b"a" * 10])).status_code == 413


def test_secreto_de_la_aplicacion(navegador):
    d = {"grant_type": "refresh_token", "refresh_token": "x.y"}
    r = navegador.post("/token", data=d, auth=("reportes", "malo"))
    assert r.status_code == 401 and r.json()["error"] == "invalid_client" and "www-authenticate" in r.headers
    assert navegador.post("/token", data=d, auth=("reportes", SECRETO)).json()["error"] == "invalid_grant"
    assert navegador.post("/token", data=d | {"client_secret": SECRETO}, auth=("reportes", SECRETO)).json()["error"] == "invalid_request"
    assert navegador.post("/token", data=d, headers={"authorization": "Basic %%%"}).status_code == 401


def test_descubrimiento_y_llaves(navegador, ana, x):
    d = navegador.get("/.well-known/openid-configuration").json()
    assert d["issuer"] == EMISOR and d["code_challenge_methods_supported"] == ["S256"]
    rutas = {v.removeprefix(EMISOR) for k, v in d.items() if k.endswith(("_endpoint", "_uri"))}
    assert all(navegador.request("OPTIONS", r).status_code != 404 for r in rutas)
    # Una biblioteca que no es Llave acepta lo que Llave firma.
    entrar(navegador)
    x.cuentas.acordar(ana.id, "almacen", {"openid", "profile", "roles"})
    ficha = canje(navegador, de_url(navegador.get("/autorizar", params=pedido()).headers["location"])["code"]).json()["id_token"]
    llaves = jwt.PyJWKSet.from_dict(navegador.get(d["jwks_uri"].removeprefix(EMISOR)).json())
    kid = jwt.get_unverified_header(ficha)["kid"]
    datos = jwt.decode(ficha, llaves[kid].key, ["ES256"], audience="almacen", issuer=EMISOR, options={"verify_iat": False, "verify_exp": False})
    assert datos["sub"] == ana.id


def test_activar_segundo_factor(navegador, ana, x, reloj):
    otra = x.sesiones.abrir(ana.id, ("pwd",), "Otra")
    entrar(navegador)
    secreto = re.search(r'class="secreto">([A-Z2-7]+)<', navegador.post("/cuenta/segundo/empezar").text)[1]
    assert navegador.post("/cuenta/segundo/activar", data={"codigo": "000000"}).status_code == 400
    html = navegador.post("/cuenta/segundo/activar", data={"codigo": totp.codigo(secreto, int(reloj()) // 30)}).text
    respaldo = re.findall(r"<li><code>([0-9a-f]{16})</code>", html)
    assert len(respaldo) == 8 and x.sesiones.de_cookie(otra) is None
    navegador.post("/salir")
    r = entrar(navegador)
    assert r.status_code == 200 and "set-cookie" not in r.headers
    r = navegador.post("/segundo", data={"pendiente": oculto(r.text, "pendiente"), "codigo": respaldo[0], "pedido": ""})
    assert r.headers["location"] == "/cuenta"


def test_cambios_delicados_piden_haber_entrado_hace_poco(navegador, ana, reloj):
    entrar(navegador)
    reloj.t += RECIENTE + 1
    for ruta in ("/cuenta/segundo/empezar", "/cuenta/passkey/opciones"):
        assert navegador.post(ruta).status_code == 403


def test_cuenta_desactivada_queda_fuera(navegador, ana, x):
    entrar(navegador)
    x.cuentas.activar(ana.id, False)
    assert navegador.get("/cuenta").headers["location"] == "/entrar"


def test_el_emisor_debe_ser_https(cuentas, efimero, x):
    for malo in ("http://llave.test", "https://llave.test/", "https://llave.test/ruta", "llave.test"):
        with pytest.raises(ValueError):
            armar(malo, [], x.oauth.llavero, cuentas, efimero)


# --- Passkeys ---


def registrar(n, d):
    op = n.post("/cuenta/passkey/opciones").json()
    return n.post("/cuenta/passkey/guardar", json={"credencial": d.crear(op), "nombre": "Teléfono"})


def con_passkey(n, d, cambiar=lambda o, c: (o, c)):
    r = n.post("/passkey/opciones").json()
    opciones, credencial = cambiar(r["opciones"], d.firmar(r["opciones"]))
    return n.post("/passkey/entrar", json={"intento": r["intento"], "credencial": credencial, "pedido": ""})


@pytest.fixture
def telefono(navegador, ana):
    d = Dispositivo()
    entrar(navegador)
    assert registrar(navegador, d).status_code == 200
    navegador.post("/salir")
    return d


def test_entrar_con_passkey(navegador, telefono, ana, x):
    r = con_passkey(navegador, telefono)
    assert r.json() == {"a": "/cuenta"}
    assert navegador.get("/cuenta").status_code == 200
    assert x.sesiones.de_cuenta(ana.id)[0].metodos == ("hwk", "user", "mfa")


def test_un_sitio_imitador_no_consigue_nada(navegador, telefono):
    telefono.origen = "https://1lave.test"
    assert con_passkey(navegador, telefono).status_code == 401
    telefono.origen, telefono.sitio = EMISOR, "1lave.test"
    assert con_passkey(navegador, telefono).status_code == 401


def test_respuesta_grabada(navegador, telefono):
    r = navegador.post("/passkey/opciones").json()
    cuerpo = {"intento": r["intento"], "credencial": telefono.firmar(r["opciones"]), "pedido": ""}
    assert navegador.post("/passkey/entrar", json=cuerpo).status_code == 200
    assert navegador.post("/passkey/entrar", json=cuerpo).status_code == 401
    otro = navegador.post("/passkey/opciones").json()["intento"]
    assert navegador.post("/passkey/entrar", json=cuerpo | {"intento": otro}).status_code == 401


def test_respuesta_grabada_de_un_telefono_que_no_lleva_cuenta(navegador, ana):
    """Las passkeys que se sincronizan entre dispositivos mandan siempre cero: ahí solo protege el reto."""
    d = Dispositivo(cuenta_usos=False)
    entrar(navegador)
    assert registrar(navegador, d).status_code == 200
    r = navegador.post("/passkey/opciones").json()
    cuerpo = {"intento": r["intento"], "credencial": d.firmar(r["opciones"]), "pedido": ""}
    assert navegador.post("/passkey/entrar", json=cuerpo).status_code == 200
    assert navegador.post("/passkey/entrar", json=cuerpo).status_code == 401


def test_sin_desbloquear_el_dispositivo(navegador, telefono):
    telefono.verifica = False
    assert con_passkey(navegador, telefono).status_code == 401


def test_copia_del_dispositivo(navegador, telefono):
    assert con_passkey(navegador, telefono).status_code == 200
    telefono.usos = 0  # una copia vieja cuenta menos usos que el original
    assert con_passkey(navegador, telefono).status_code == 401


def test_firma_de_otra_llave(navegador, telefono):
    ladron = Dispositivo()
    ladron.id = telefono.id
    ladron.usos = 50
    assert con_passkey(navegador, ladron).status_code == 401


def test_passkey_quitada_o_mal_hecha(navegador, telefono, ana, x):
    for basura in ({}, {"id": 1}, {"id": "x", "response": []}, {"id": x.cuentas.passkeys(ana.id)[0][0]}):
        r = navegador.post("/passkey/opciones").json()
        assert navegador.post("/passkey/entrar", json={"intento": r["intento"], "credencial": basura}).status_code == 401
    x.cuentas.borrar_passkey(ana.id, x.cuentas.passkeys(ana.id)[0][0])
    assert con_passkey(navegador, telefono).status_code == 401


def test_registro_desde_otro_origen_o_repetido(navegador, telefono):
    entrar(navegador)
    assert registrar(navegador, telefono).status_code == 400
    assert registrar(navegador, Dispositivo(origen="https://malo.test")).status_code == 400
    assert registrar(navegador, Dispositivo(verifica=False)).status_code == 400

"""Lo que usa la página: el servicio completo en memoria, una persona, dos aplicaciones y seis ataques."""

import base64
import json
import re
import time
from contextlib import nullcontext
from dataclasses import replace
from unittest.mock import patch

from argon2 import PasswordHasher

from llave import oauth, totp
from llave.almacen import Memoria
from llave.claves import Llavero, nueva_pem
from llave.cuentas import Cuentas
from llave.entrada import Entrada, NoEntra
from llave.oauth import App, ErrorOAuth, OAuth, PedidoFalso
from llave.secretos import nuevo, reto_pkce
from llave.sesiones import Sesiones
from llave.verificar import PermisoInvalido, Verificador

EMISOR = "https://llave.ejemplo.mx"
CORREO, CLAVE = "ana@ejemplo.mx", "lluvia en la azotea"
APPS = [
    {"id": "almacen", "nombre": "Almacén", "regresos": ["https://almacen.ejemplo.mx/regreso"], "audiencia": "almacen"},
    {"id": "reportes", "nombre": "Reportes", "regresos": ["https://reportes.ejemplo.mx/regreso"], "audiencia": "reportes"},
]
COMUNES = [
    "123456789012", "contraseña123", "qwertyuiop12", "ejemplo123456", "ana123456789", "mexico202612",
    "administrador", "bienvenido123", "password1234", CLAVE,
]  # fmt: skip


class Demo:
    def __init__(self):
        self.ajuste = 0
        self.ahora = lambda: time.time() + self.ajuste
        efimero = Memoria(self.ahora)
        # Un solo hilo y 19 MB: el mínimo que recomienda OWASP, para que también corra en un teléfono.
        self.cuentas = Cuentas(":memory:", PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1))
        self.sesiones = Sesiones(efimero, self.ahora)
        self.entrada = Entrada(self.cuentas, self.sesiones, efimero, self.ahora)
        self.oauth = OAuth(EMISOR, [App.leer(a) for a in APPS], Llavero([nueva_pem()]), self.cuentas, self.sesiones, efimero, self.ahora)
        self.ana = self.cuentas.crear(CORREO, "Ana", CLAVE)
        self.cuentas.dar_permiso(self.ana.id, "almacen", "capturista")
        self.cuentas.dar_permiso(self.ana.id, "reportes", "lectora")
        self.secreto = totp.nuevo_secreto()
        self.cuentas.poner_totp(self.ana.id, self.secreto, 0)
        self.pendiente = None
        self.cookies: dict[str, str] = {}
        self.fichas: dict[tuple[str, str], dict] = {}
        self.avisos: dict[tuple[str, str], str] = {}
        # El teléfono de Ana ya había entrado, para que haya algo que cerrar a distancia.
        self.cookies["telefono"] = self.sesiones.abrir(self.ana.id, ("pwd", "otp", "mfa"), "Teléfono")
        self.abrir("telefono", "almacen")

    # --- Entrar ---

    def con_clave(self, clave: str) -> str:
        try:
            self.pendiente = self.entrada.con_clave(CORREO, clave, "tu red", "Esta computadora").pendiente
            return ""
        except NoEntra as e:
            return str(e)

    def telefono(self) -> str:
        t = self.ahora()
        return json.dumps({"codigo": totp.codigo(self.secreto, int(t) // totp.PASO), "quedan": totp.PASO - int(t) % totp.PASO})

    def con_codigo(self, codigo: str) -> str:
        try:
            self.cookies["computadora"] = self.entrada.con_segundo(self.pendiente or "", codigo, "Esta computadora").cookie
            self.pendiente = None
            return ""
        except NoEntra as e:
            return str(e)

    def abrir(self, donde: str, app: str) -> bool:
        """La aplicación manda a la persona a Llave, y Llave la regresa con un código que se canjea."""
        s = self.sesiones.de_cookie(self.cookies.get(donde))
        if s is None:
            return False
        verificador = nuevo()
        codigo = self._codigo(s, app, verificador)
        self.fichas[donde, app] = self._canjear(app, codigo, verificador)
        self.avisos.pop((donde, app), None)
        return True

    def renovar(self, donde: str, app: str) -> bool:
        """Lo que hace cada aplicación por su cuenta cada cinco minutos."""
        try:
            self.fichas[donde, app] = self.oauth.renovar(self.oauth.apps[app], self.fichas[donde, app]["refresh_token"])
            return True
        except ErrorOAuth as e:
            del self.fichas[donde, app]
            self.avisos[donde, app] = str(e)
            return False

    def cerrar(self, id_: str) -> bool:
        return self.sesiones.cerrar(self.ana.id, id_)

    def estado(self) -> str:
        actual = self.sesiones.de_cookie(self.cookies.get("computadora"))
        return json.dumps(
            {
                "dentro": actual is not None,
                "pendiente": self.pendiente is not None,
                "sesiones": [
                    {"id": s.id, "nombre": s.navegador, "actual": bool(actual) and s.id == actual.id, "metodos": s.metodos} for s in self.sesiones.de_cuenta(self.ana.id)
                ],
                "apps": [
                    {
                        "donde": donde,
                        "id": a["id"],
                        "nombre": a["nombre"],
                        "abierta": (donde, a["id"]) in self.fichas,
                        "aviso": self.avisos.get((donde, a["id"]), ""),
                        "permiso": _cuerpo(self.fichas[donde, a["id"]]["access_token"]) if (donde, a["id"]) in self.fichas else None,
                    }
                    for donde in ("computadora", "telefono")
                    for a in APPS
                ],
            }
        )

    # --- Piezas para los ataques ---

    def _pedido(self, app: str, verificador: str, regreso: str | None = None) -> oauth.Pedido:
        return self.oauth.revisar_pedido(
            {
                "client_id": app,
                "redirect_uri": regreso or self.oauth.apps[app].regresos[0],
                "response_type": "code",
                "scope": "openid profile roles",
                "state": nuevo(),
                "code_challenge": reto_pkce(verificador),
                "code_challenge_method": "S256",
            }
        )

    def _codigo(self, sesion, app: str, verificador: str, regreso: str | None = None) -> str:
        return re.search(r"[?&]code=([^&]+)", self.oauth.dar_codigo(self._pedido(app, verificador, regreso), sesion))[1]

    def _canjear(self, app: str, codigo: str, verificador: str, regreso: str | None = None) -> dict:
        return self.oauth.canjear(self.oauth.apps[app], codigo, regreso or self.oauth.apps[app].regresos[0], verificador)

    def _sesion_ana(self):
        return self.sesiones.de_cookie(self.sesiones.abrir(self.ana.id, ("pwd", "otp", "mfa"), "Víctima"))


def _cuerpo(permiso: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(permiso.split(".")[1] + "=="))


def _corto(valor: str) -> str:
    return valor if len(valor) <= 28 else f"{valor[:20]}…{valor[-5:]}"


class Pasos(list):
    def ana(self, texto, dato=""):
        self.append({"quien": "ana", "texto": texto, "dato": dato})

    def ladron(self, texto, dato=""):
        self.append({"quien": "ladron", "texto": texto, "dato": dato})

    def llave(self, texto, dato=""):
        self.append({"quien": "llave", "texto": texto, "dato": dato})


# --- Los seis ataques. Cada uno devuelve si el atacante consiguió entrar. ---


def codigo_robado(d: Demo, p: Pasos, defensa: bool) -> bool:
    verificador = nuevo()
    codigo = d._codigo(d._sesion_ana(), "almacen", verificador)
    p.ana("Entra a Almacén. El código viaja en la dirección de su navegador.", f"/regreso?code={_corto(codigo)}")
    p.ladron("Lee esa dirección en un registro del servidor y canjea el código antes que ella.")
    # Sin la defensa, Llave no compara el verificador con el reto que mandó la aplicación.
    with nullcontext() if defensa else patch.object(oauth, "reto_pkce", lambda _: reto_pkce(verificador)):
        try:
            d._canjear("almacen", codigo, nuevo())
        except ErrorOAuth as e:
            p.llave("Pide el verificador que solo tiene el navegador de Ana.", f"{e.codigo}: {e.detalle}")
            d._canjear("almacen", codigo, verificador)
            p.ana("Canjea su código y entra. El intento no la afectó.")
            return False
    p.llave("Entrega un permiso de acceso a nombre de Ana.")
    return True


def regreso_falso(d: Demo, p: Pasos, defensa: bool) -> bool:
    falso = "https://almacen.ejemplo.mx.premios.example/regreso"
    p.ladron("Le manda a Ana un enlace a Llave que parece de Almacén, pero regresa a otro sitio.", falso)
    p.ana("Abre el enlace. Ya tenía su sesión abierta.")

    class EmpiezaCon(tuple):
        def __contains__(self, r):
            return r.startswith("https://almacen.ejemplo.mx")

    app = d.oauth.apps["almacen"]
    apps = d.oauth.apps if defensa else d.oauth.apps | {"almacen": replace(app, regresos=EmpiezaCon(app.regresos))}
    with patch.object(d.oauth, "apps", apps):
        try:
            verificador = nuevo()
            codigo = d._codigo(d._sesion_ana(), "almacen", verificador, falso)
        except PedidoFalso as e:
            p.llave("Compara la dirección letra por letra y se detiene sin redirigir.", str(e))
            return False
        p.llave("Solo revisa cómo empieza la dirección, y manda el código al sitio falso.", f"?code={_corto(codigo)}")
        d._canjear("almacen", codigo, verificador, falso)
        p.ladron("Recibe el código. Como él armó el enlace, también tiene el verificador.")
        return True


def ficha_copiada(d: Demo, p: Pasos, defensa: bool) -> bool:
    verificador = nuevo()
    f = d._canjear("almacen", d._codigo(d._sesion_ana(), "almacen", verificador), verificador)["refresh_token"]
    almacen = d.oauth.apps["almacen"]
    p.ladron("Copia la ficha con que Almacén renueva el acceso de Ana.", _corto(f))
    # Sin la defensa, una ficha usada sigue sirviendo.
    with nullcontext() if defensa else patch.object(oauth, "iguales", lambda a, b: True):
        de_ana = d.oauth.renovar(almacen, f)["refresh_token"]
        p.ana(f"Almacén renueva su acceso. Llave le da una ficha nueva{' y da por usada la anterior' if defensa else ''}.", _corto(de_ana))
        try:
            d.oauth.renovar(almacen, f)
        except ErrorOAuth:
            p.ladron("Usa su copia.")
            p.llave("Esa ficha ya se había usado: alguien tiene una copia. Anula todas las que salieron de ahí.")
            try:
                d.oauth.renovar(almacen, de_ana)
            except ErrorOAuth as e:
                p.ana("Almacén le pide entrar otra vez, y la copia ya no sirve para nada.", e.detalle)
            return False
        p.ladron("Usa su copia y obtiene acceso.")
        d.oauth.renovar(almacen, f)
        p.ladron("Puede repetirlo mientras dure la sesión de Ana, sin que nadie lo note.")
        return True


def permiso_alterado(d: Demo, p: Pasos, defensa: bool) -> bool:
    verificador = nuevo()
    permiso = d._canjear("almacen", d._codigo(d._sesion_ana(), "almacen", verificador), verificador)["access_token"]
    p.ana("Tiene un permiso de capturista en Almacén.", '"roles": ["capturista"]')
    cabeza, _, firma = permiso.split(".")
    cuerpo = json.dumps(_cuerpo(permiso) | {"roles": ["administrador"]}).encode()
    falso = f"{cabeza}.{base64.urlsafe_b64encode(cuerpo).rstrip(b'=').decode()}.{firma}"
    p.ladron("Abre el permiso, cambia el rol y lo presenta en Almacén.", '"roles": ["administrador"]')
    if defensa:
        try:
            Verificador(EMISOR, "almacen", {"keys": d.oauth.llavero.publicas}, ahora=d.ahora).comprobar(falso)
        except PermisoInvalido as e:
            p.llave("Almacén revisa la firma con la llave pública de Llave. No corresponde.", str(e))
            return False
    p.llave("Almacén lee el permiso sin revisar la firma.", f"roles: {_cuerpo(falso)['roles'][0]}")
    return True


def adivinar(d: Demo, p: Pasos, defensa: bool) -> bool:
    p.ladron(f"Prueba {len(COMUNES)} contraseñas de una lista filtrada. La de Ana es la última.")
    red = nuevo()
    with nullcontext() if defensa else patch.object(d.entrada, "_contar", lambda *_: None):
        for i, clave in enumerate(COMUNES, 1):
            try:
                d.entrada.con_clave(CORREO, clave, red, "")
            except NoEntra as e:
                if "Demasiados" in str(e):
                    p.llave(f"En el intento {i} deja de comprobar contraseñas desde esa red.", str(e))
                    p.ana("Entra sin problema desde la suya: el límite no la deja fuera.")
                    return False
                continue
            p.llave(f"Acepta la contraseña en el intento {i}.")
            p.ladron("Ya solo le falta el segundo factor. Si Ana no lo tuviera, estaría dentro.")
            return True
    raise AssertionError


def codigo_visto(d: Demo, p: Pasos, defensa: bool) -> bool:
    # Una cuenta aparte, para no gastar el código que ve quien usa la página.
    correo, secreto = f"{nuevo()}@ejemplo.mx", totp.nuevo_secreto()
    cuenta = d.cuentas.crear(correo, "Ana", CLAVE)
    d.cuentas.poner_totp(cuenta.id, secreto, 0)
    codigo = totp.codigo(secreto, int(d.ahora()) // totp.PASO)
    pasa = lambda: d.entrada.con_segundo(d.entrada.con_clave(correo, CLAVE, nuevo(), "").pendiente, codigo, "")  # noqa: E731
    pasa()
    p.ana("Entra con su contraseña y el código de su teléfono.", codigo)
    p.ladron("Vio las dos cosas por encima de su hombro y las escribe enseguida.", codigo)
    valido = lambda _id, dado, ahora: totp.contador_valido(secreto, dado, ahora) is not None  # noqa: E731
    with nullcontext() if defensa else patch.object(d.cuentas, "comprobar_segundo", valido):
        try:
            pasa()
        except NoEntra as e:
            p.llave("El código sigue vigente, pero ya se usó una vez.", str(e))
            return False
    p.llave("El código sigue vigente, así que lo acepta otra vez.")
    return True


ATAQUES = {f.__name__: f for f in (codigo_robado, regreso_falso, ficha_copiada, permiso_alterado, adivinar, codigo_visto)}


def atacar(cual: str, defensa: bool) -> str:
    """Cada ataque corre contra un servicio recién hecho, para que uno no afecte al siguiente."""
    pasos = Pasos()
    entro = ATAQUES[cual](Demo(), pasos, defensa)
    return json.dumps({"entro": entro, "pasos": pasos})

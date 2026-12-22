"""Las páginas y los puntos de entrada de Llave."""

import base64
import binascii
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlencode, urlsplit

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader

from . import totp
from .almacen import Efimero
from .claves import Llavero
from .cuentas import Cuenta, Cuentas
from .entrada import DemasiadosIntentos, Entrada, NoEntra
from .oauth import ALCANCES, App, ErrorConRegreso, ErrorOAuth, OAuth, Pedido, PedidoFalso
from .passkeys import METODOS, Passkeys
from .secretos import huella, nuevo
from .sesiones import MAXIMO, Sesion, Sesiones

COOKIE = "__Host-llave"
RECIENTE = 10 * 60
MAXIMO_CUERPO = 32 * 1024
AQUI = Path(__file__).parent
DE_APPS = ("/token", "/revocar", "/examinar")  # las llaman servidores y aplicaciones; no leen la cookie


def equipo(navegador: str) -> str:
    """«Chrome en Windows», para que cada quien reconozca su equipo. Es solo una pista: el navegador puede mentir."""
    # El orden importa: Edge y Opera también dicen Chrome, y Chrome también dice Safari.
    marcas = (("Edg", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("CriOS/", "Chrome"), ("Safari/", "Safari"))
    sistemas = (("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"), ("Mac OS", "Mac"), ("Linux", "Linux"))
    marca, sistema = (next((n for clave, n in lista if clave in navegador), "") for lista in (marcas, sistemas))
    return f"{marca} en {sistema}" if marca and sistema else navegador


class HayQueEntrar(Exception):
    pass


@dataclass
class Piezas:
    emisor: str
    cuentas: Cuentas
    sesiones: Sesiones
    entrada: Entrada
    oauth: OAuth
    passkeys: Passkeys
    efimero: Efimero
    ahora: Callable[[], float]


def armar(emisor: str, apps: list[App], llavero: Llavero, cuentas: Cuentas, efimero: Efimero, ahora: Callable[[], float] = time.time) -> Piezas:
    u = urlsplit(emisor)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1") or u.path or u.query or not u.hostname:
        raise ValueError("El emisor debe ser https, sin ruta ni diagonal al final. Solo en tu computadora puede ser http.")
    sesiones = Sesiones(efimero, ahora)
    return Piezas(
        emisor,
        cuentas,
        sesiones,
        Entrada(cuentas, sesiones, efimero, ahora),
        OAuth(emisor, apps, llavero, cuentas, sesiones, efimero, ahora),
        Passkeys(emisor, cuentas, efimero),
        efimero,
        ahora,
    )


def crear(x: Piezas) -> FastAPI:
    api = FastAPI(title="Llave", docs_url=None, redoc_url=None, openapi_url=None)
    plantillas = Environment(loader=FileSystemLoader(AQUI / "paginas"), autoescape=True)
    plantillas.filters["equipo"] = equipo
    plantillas.filters["hora"] = lambda t: time.strftime("%d/%m/%Y %H:%M", time.localtime(t))
    api.mount("/publico", StaticFiles(directory=AQUI / "publico"))

    # --- Reglas para todas las respuestas ---

    @api.middleware("http")
    async def proteger(pedido: Request, sigue):
        largo = pedido.headers.get("content-length", "0")
        if pedido.method == "POST" and (not largo.isdigit() or int(largo) > MAXIMO_CUERPO or "transfer-encoding" in pedido.headers):
            r: Response = JSONResponse({"error": "invalid_request"}, 413)
        # Ni con cookie ni sin ella: un sitio ajeno tampoco debe poder meterte en la cuenta de otra persona.
        elif pedido.method == "POST" and pedido.url.path not in DE_APPS and pedido.headers.get("origin") != x.emisor:
            r = JSONResponse({"error": "origen no permitido"}, 403)
        else:
            r = await sigue(pedido)
        r.headers.setdefault("Content-Security-Policy", politica())
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        # «no-referrer» haría que los formularios propios lleguen con origen «null».
        r.headers["Referrer-Policy"] = "same-origin"
        if x.emisor.startswith("https:"):
            r.headers["Strict-Transport-Security"] = "max-age=63072000"
        if not pedido.url.path.startswith(("/publico", "/.well-known")):
            r.headers["Cache-Control"] = "no-store"
        return r

    # Solo las aplicaciones del navegador, y sin cookies.
    origenes = {f"{u.scheme}://{u.netloc}" for a in x.oauth.apps.values() if a.secreto is None for u in map(urlsplit, a.regresos)}
    api.add_middleware(CORSMiddleware, allow_origins=sorted(origenes), allow_methods=["GET", "POST"], allow_headers=["Authorization"])

    def politica(regreso: str | None = None) -> str:
        # Chrome aplica form-action también a la redirección que sigue al formulario: hay que incluir a la aplicación.
        destino = f" {urlsplit(regreso).scheme}://{urlsplit(regreso).netloc}" if regreso else ""
        return (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; "
            f"form-action 'self'{destino}; frame-ancestors 'none'; base-uri 'none'"
        )

    def pagina(nombre: str, estado: int = 200, regreso: str | None = None, **datos) -> HTMLResponse:
        return HTMLResponse(plantillas.get_template(nombre).render(**datos), estado, {"Content-Security-Policy": politica(regreso)})

    @api.exception_handler(HayQueEntrar)
    def _entrar(_p, _e):
        return RedirectResponse("/entrar", 303)

    @api.exception_handler(PedidoFalso)
    def _falso(_p, e):
        return pagina("aviso.html", 400, titulo="No se puede continuar", texto=str(e))

    @api.exception_handler(ErrorOAuth)
    def _oauth(_p, e):
        if isinstance(e, ErrorConRegreso):
            return RedirectResponse(e.regreso, 303)
        estado = 401 if e.codigo == "invalid_client" else 400
        cabeza = {"WWW-Authenticate": 'Basic realm="llave"'} if estado == 401 else {}
        return JSONResponse({"error": e.codigo, "error_description": e.detalle}, estado, cabeza)

    # --- Quién está ---

    def sesion_de(pedido: Request) -> Sesion | None:
        s = x.sesiones.de_cookie(pedido.cookies.get(COOKIE))
        if s and not ((c := x.cuentas.por_id(s.cuenta)) and c.activa):
            return None
        return s

    def dentro(pedido: Request) -> tuple[Sesion, Cuenta]:
        if (s := sesion_de(pedido)) is None:
            raise HayQueEntrar
        return s, x.cuentas.por_id(s.cuenta)

    def hace_poco(s: Sesion) -> None:
        if x.ahora() - s.entro > RECIENTE:
            raise HTTPException(403, "Para este cambio, sal y vuelve a entrar.")

    def red(pedido: Request) -> str:
        return pedido.client.host if pedido.client else "?"

    def con_cookie(pedido: Request, cookie: str, a: str) -> Response:
        # Si había otra sesión en este navegador, se cierra: no queda abierta sin que nadie la vea.
        if vieja := sesion_de(pedido):
            x.sesiones.cerrar(vieja.cuenta, vieja.id)
        r = RedirectResponse(a, 303)
        r.set_cookie(COOKIE, cookie, max_age=MAXIMO, path="/", secure=True, httponly=True, samesite="lax")
        return r

    # --- El camino de una aplicación ---

    def pedido_de(id_: str | None) -> Pedido | None:
        crudo = x.efimero.leer(f"pedido:{huella(id_)}") if id_ else None
        return Pedido.de_json(crudo) if crudo else None

    def despues(id_: str | None) -> str:
        return f"/seguir?{urlencode({'pedido': id_})}" if pedido_de(id_) else "/cuenta"

    @api.get("/autorizar")
    def autorizar(pedido: Request):
        pares = pedido.query_params.multi_items()
        if len({k for k, _ in pares}) != len(pares):
            raise PedidoFalso("La aplicación mandó un dato repetido.")
        p = x.oauth.revisar_pedido(dict(pares))
        id_ = nuevo()
        x.efimero.poner(f"pedido:{huella(id_)}", p.a_json(), 600)
        return seguir(pedido, id_)

    @api.get("/seguir")
    def seguir(pedido: Request, pedido_id: str = ""):
        id_ = pedido_id or pedido.query_params.get("pedido", "")
        p = pedido_de(id_)
        if p is None:
            raise PedidoFalso("Pasó demasiado tiempo. Vuelve a la aplicación y empieza de nuevo.")
        s = sesion_de(pedido)
        if x.oauth.debe_entrar(p, s):
            if p.prompt == "none":
                return RedirectResponse(x.oauth.negar(p, "login_required"), 303)
            return RedirectResponse(f"/entrar?{urlencode({'pedido': id_})}", 303)
        if x.oauth.debe_aceptar(p, s):
            if p.prompt == "none":
                return RedirectResponse(x.oauth.negar(p, "consent_required"), 303)
            return pagina(
                "permitir.html", regreso=p.regreso, pedido=id_, app=x.oauth.apps[p.app], cuenta=x.cuentas.por_id(s.cuenta), alcances=[ALCANCES[a] for a in p.alcances]
            )
        x.efimero.borrar(f"pedido:{huella(id_)}")
        return RedirectResponse(x.oauth.dar_codigo(p, s), 303)

    @api.post("/permitir")
    def permitir(pedido: Request, pedido_id: str = Form(alias="pedido"), decide: str = Form()):
        s, _ = dentro(pedido)
        p = pedido_de(pedido_id)
        # «tomar» y no «leer»: aceptar dos veces no da dos códigos.
        if p is None or x.oauth.debe_entrar(p, s) or x.efimero.tomar(f"pedido:{huella(pedido_id)}") is None:
            raise PedidoFalso("Pasó demasiado tiempo. Vuelve a la aplicación y empieza de nuevo.")
        if decide != "si":
            return RedirectResponse(x.oauth.negar(p), 303)
        x.cuentas.acordar(s.cuenta, p.app, set(p.alcances))
        return RedirectResponse(x.oauth.dar_codigo(p, s), 303)

    # --- Entrar y salir ---

    @api.get("/entrar")
    def ver_entrar(pedido: str = ""):
        p = pedido_de(pedido)
        return pagina("entrar.html", regreso=p.regreso if p else None, pedido=pedido, app=x.oauth.apps[p.app] if p else None)

    @api.post("/entrar")
    def entrar(peticion: Request, correo: str = Form(max_length=254), clave: str = Form(max_length=200), pedido: str = Form("")):
        p = pedido_de(pedido)
        try:
            r = x.entrada.con_clave(correo, clave, red(peticion), peticion.headers.get("user-agent", ""))
        except NoEntra as e:
            estado = 429 if isinstance(e, DemasiadosIntentos) else 401
            return pagina("entrar.html", estado, p.regreso if p else None, pedido=pedido, app=x.oauth.apps[p.app] if p else None, error=str(e), correo=correo)
        if r.pendiente:
            return pagina("segundo.html", regreso=p.regreso if p else None, pedido=pedido, pendiente=r.pendiente)
        return con_cookie(peticion, r.cookie, despues(pedido))

    @api.post("/segundo")
    def segundo(peticion: Request, pendiente: str = Form(max_length=100), codigo: str = Form(max_length=40), pedido: str = Form("")):
        p = pedido_de(pedido)
        try:
            r = x.entrada.con_segundo(pendiente, codigo, peticion.headers.get("user-agent", ""))
        except NoEntra as e:
            estado = 429 if isinstance(e, DemasiadosIntentos) else 401
            return pagina("segundo.html", estado, p.regreso if p else None, pedido=pedido, pendiente=pendiente, error=str(e))
        return con_cookie(peticion, r.cookie, despues(pedido))

    @api.post("/passkey/opciones")
    def passkey_opciones():
        return x.passkeys.opciones_entrada()

    @api.post("/passkey/entrar")
    def passkey_entrar(peticion: Request, datos: dict):
        if not isinstance(datos.get("credencial"), dict):
            raise HTTPException(400, "Petición mal hecha.")
        try:
            cuenta = x.passkeys.entrar(str(datos.get("intento")), datos["credencial"])
        except NoEntra as e:
            raise HTTPException(401, str(e)) from None
        cookie = x.sesiones.abrir(cuenta.id, METODOS, peticion.headers.get("user-agent", ""))
        a = despues(str(datos.get("pedido") or ""))
        r = con_cookie(peticion, cookie, a)
        lista = JSONResponse({"a": a})
        lista.headers["set-cookie"] = r.headers["set-cookie"]
        return lista

    @api.post("/salir")
    def salir(pedido: Request):
        s, _ = dentro(pedido)
        x.sesiones.cerrar(s.cuenta, s.id)
        r = RedirectResponse("/entrar", 303)
        r.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return r

    # --- Mi cuenta ---

    def ver_cuenta(s: Sesion, c: Cuenta, estado: int = 200, **mas) -> HTMLResponse:
        apps = [(a.nombre, x.cuentas.roles(c.id, a.id)) for a in x.oauth.apps.values()]
        return pagina(
            "cuenta.html", estado, cuenta=c, actual=s.id, sesiones=x.sesiones.de_cuenta(c.id), passkeys=x.cuentas.passkeys(c.id), apps=[a for a in apps if a[1]], **mas
        )

    @api.get("/")
    def inicio():
        return RedirectResponse("/cuenta", 303)

    @api.get("/cuenta")
    def cuenta(pedido: Request):
        return ver_cuenta(*dentro(pedido))

    @api.post("/cuenta/sesiones/cerrar")
    def cerrar(pedido: Request, sesion: str = Form(max_length=64)):
        s, c = dentro(pedido)
        if not x.sesiones.cerrar(c.id, sesion):
            raise HTTPException(404, "Esa sesión ya no existe.")
        return RedirectResponse("/cuenta", 303)

    @api.post("/cuenta/sesiones/cerrar-otras")
    def cerrar_otras(pedido: Request):
        s, c = dentro(pedido)
        x.sesiones.cerrar_todas(c.id, menos=s.id)
        return RedirectResponse("/cuenta", 303)

    @api.post("/cuenta/segundo/empezar")
    def segundo_empezar(pedido: Request):
        s, c = dentro(pedido)
        hace_poco(s)
        secreto = totp.nuevo_secreto()
        x.efimero.poner(f"totp-nuevo:{s.id}", secreto, 600)
        return ver_cuenta(s, c, secreto=secreto, enlace=totp.enlace(secreto, c.correo))

    @api.post("/cuenta/segundo/activar")
    def segundo_activar(pedido: Request, codigo: str = Form(max_length=20)):
        s, c = dentro(pedido)
        hace_poco(s)
        secreto = x.efimero.leer(f"totp-nuevo:{s.id}")
        if secreto is None:
            return RedirectResponse("/cuenta", 303)
        contador = totp.contador_valido(secreto, codigo.replace(" ", ""), x.ahora())
        if contador is None:
            return ver_cuenta(s, c, 400, secreto=secreto, enlace=totp.enlace(secreto, c.correo), error="Ese código no corresponde. Escribe el que ves ahora.")
        x.efimero.borrar(f"totp-nuevo:{s.id}")
        respaldo = x.cuentas.poner_totp(c.id, secreto, contador)
        # Las otras sesiones entraron sin segundo factor.
        x.sesiones.cerrar_todas(c.id, menos=s.id)
        return ver_cuenta(s, x.cuentas.por_id(c.id), respaldo=respaldo)

    @api.post("/cuenta/passkey/opciones")
    def nueva_passkey(pedido: Request):
        s, c = dentro(pedido)
        hace_poco(s)
        return Response(x.passkeys.opciones_registro(c, s.id), media_type="application/json")

    @api.post("/cuenta/passkey/guardar")
    def guardar_passkey(pedido: Request, datos: dict):
        s, c = dentro(pedido)
        hace_poco(s)
        if not isinstance(datos.get("credencial"), dict):
            raise HTTPException(400, "Petición mal hecha.")
        try:
            x.passkeys.registrar(c, s.id, datos["credencial"], str(datos.get("nombre", "")))
        except NoEntra as e:
            raise HTTPException(400, str(e)) from None
        return {"a": "/cuenta"}

    @api.post("/cuenta/passkey/borrar")
    def borrar_passkey(pedido: Request, passkey: str = Form(max_length=1400)):
        s, c = dentro(pedido)
        hace_poco(s)
        x.cuentas.borrar_passkey(c.id, passkey)
        return RedirectResponse("/cuenta", 303)

    # --- Lo que usan las aplicaciones ---

    def app_que_pide(pedido: Request, client_id: str, client_secret: str) -> App:
        tipo, _, resto = pedido.headers.get("authorization", "").partition(" ")
        if tipo.lower() == "basic":
            if client_secret:
                raise ErrorOAuth("invalid_request", "La aplicación se identificó de dos formas.")
            try:
                client_id, _, client_secret = base64.b64decode(resto, validate=True).decode().partition(":")
            except (binascii.Error, UnicodeDecodeError):
                raise ErrorOAuth("invalid_client", "La aplicación no se identificó bien.") from None
            client_id, client_secret = unquote(client_id), unquote(client_secret)
        return x.oauth.autenticar_app(client_id, client_secret or None)

    @api.post("/token")
    def token(
        pedido: Request,
        grant_type: str = Form(""),
        client_id: str = Form(""),
        client_secret: str = Form(""),
        code: str = Form(""),
        redirect_uri: str = Form(""),
        code_verifier: str = Form(""),
        refresh_token: str = Form(""),
    ):
        app = app_que_pide(pedido, client_id, client_secret)
        if grant_type == "authorization_code":
            return x.oauth.canjear(app, code, redirect_uri, code_verifier)
        if grant_type == "refresh_token":
            return x.oauth.renovar(app, refresh_token)
        raise ErrorOAuth("unsupported_grant_type", "Solo se acepta authorization_code o refresh_token.")

    @api.post("/revocar")
    def revocar(pedido: Request, token: str = Form(""), client_id: str = Form(""), client_secret: str = Form("")):
        x.oauth.revocar(app_que_pide(pedido, client_id, client_secret), token)
        return Response(status_code=200)

    @api.post("/examinar")
    def examinar(pedido: Request, token: str = Form(""), client_id: str = Form(""), client_secret: str = Form("")):
        return x.oauth.examinar(app_que_pide(pedido, client_id, client_secret), token)

    @api.get("/quien")
    def quien(pedido: Request):
        tipo, _, permiso = pedido.headers.get("authorization", "").partition(" ")
        if tipo.lower() != "bearer" or (datos := x.oauth.quien_es(permiso)) is None:
            return JSONResponse({"error": "invalid_token"}, 401, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        return datos

    @api.get("/.well-known/jwks.json")
    def llaves():
        return {"keys": x.oauth.llavero.publicas}

    @api.get("/.well-known/openid-configuration")
    def descubrir():
        formas = ["none", "client_secret_basic", "client_secret_post"]
        return {
            "issuer": x.emisor,
            "authorization_endpoint": f"{x.emisor}/autorizar",
            "token_endpoint": f"{x.emisor}/token",
            "userinfo_endpoint": f"{x.emisor}/quien",
            "jwks_uri": f"{x.emisor}/.well-known/jwks.json",
            "revocation_endpoint": f"{x.emisor}/revocar",
            "introspection_endpoint": f"{x.emisor}/examinar",
            "scopes_supported": list(ALCANCES),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": formas,
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": True,
            "prompt_values_supported": ["none", "login", "consent"],
        }

    return api

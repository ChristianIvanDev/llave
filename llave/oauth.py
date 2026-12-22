"""OAuth 2.1 y OpenID Connect: código con PKCE, canje, renovación con relevo y revocación."""

import json
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from urllib.parse import urlencode, urlsplit

from .almacen import Efimero
from .claves import Llavero
from .cuentas import Cuenta, Cuentas
from .secretos import huella, iguales, nuevo, reto_pkce
from .sesiones import MAXIMO, Sesion, Sesiones
from .verificar import PermisoInvalido, Verificador

ALCANCES = {
    "openid": "Saber que eres tú",
    "profile": "Ver tu nombre",
    "email": "Ver tu correo",
    "roles": "Saber qué puedes hacer en la aplicación",
}
VIDA_CODIGO = 60
VIDA_ACCESO = 300
_RETO = re.compile(r"[A-Za-z0-9_-]{43}")
_VERIFICADOR = re.compile(r"[A-Za-z0-9._~-]{43,128}")


@dataclass(frozen=True)
class App:
    id: str
    nombre: str
    regresos: tuple[str, ...]
    audiencia: str
    alcances: frozenset[str]
    secreto: str | None = None  # huella del secreto; None si corre en el navegador o el teléfono y no puede guardarlo

    @classmethod
    def leer(cls, d: dict) -> "App":
        for r in d["regresos"]:
            u = urlsplit(r)
            local = u.hostname in ("localhost", "127.0.0.1", "::1")
            if u.fragment or "*" in r or not u.hostname or not (u.scheme == "https" or u.scheme == "http" and local):
                raise ValueError(f"{d['id']}: la dirección de regreso {r!r} no sirve; usa https, sin # ni *.")
        alcances = frozenset(d.get("alcances", ALCANCES))
        if sobran := alcances - ALCANCES.keys():
            raise ValueError(f"{d['id']}: no existen los alcances {sorted(sobran)}")
        return cls(d["id"], d["nombre"], tuple(d["regresos"]), d["audiencia"], alcances, d.get("secreto_sha256"))


class PedidoFalso(Exception):
    """No se sabe quién pide o a dónde regresar. Se le dice a la persona y nunca se redirige."""


class ErrorOAuth(Exception):
    def __init__(self, codigo: str, detalle: str):
        super().__init__(detalle)
        self.codigo, self.detalle = codigo, detalle


class ErrorConRegreso(ErrorOAuth):
    def __init__(self, codigo: str, detalle: str, regreso: str):
        super().__init__(codigo, detalle)
        self.regreso = regreso


@dataclass(frozen=True)
class Pedido:
    app: str
    regreso: str
    alcances: tuple[str, ...]
    reto: str
    estado: str
    nonce: str | None
    prompt: str | None
    creado: int

    def a_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def de_json(cls, crudo: str) -> "Pedido":
        d = json.loads(crudo)
        return cls(**{**d, "alcances": tuple(d["alcances"])})


class OAuth:
    def __init__(
        self,
        emisor: str,
        apps: list[App],
        llavero: Llavero,
        cuentas: Cuentas,
        sesiones: Sesiones,
        efimero: Efimero,
        ahora: Callable[[], float] = time.time,
    ):
        self.emisor = emisor
        self.apps = {a.id: a for a in apps}
        if len(self.apps) != len(apps) or len({a.audiencia for a in apps}) != len(apps):
            raise ValueError("Dos aplicaciones comparten identificador o audiencia.")
        self.llavero, self._c, self._s, self._e, self._ahora = llavero, cuentas, sesiones, efimero, ahora

    # --- 1. La aplicación manda a la persona a Llave ---

    def _regresar(self, regreso: str, **datos: str) -> str:
        # «iss» dice quién contesta: evita que una aplicación confunda la respuesta de dos servidores (RFC 9207).
        return f"{regreso}{'&' if '?' in regreso else '?'}{urlencode({**datos, 'iss': self.emisor})}"

    def revisar_pedido(self, p: dict[str, str]) -> Pedido:
        app = self.apps.get(p.get("client_id", ""))
        if app is None:
            raise PedidoFalso("Llave no conoce la aplicación que te mandó aquí.")
        regreso = p.get("redirect_uri", "")
        # Igual, letra por letra. Aceptar «empieza con…» es como se roban códigos.
        if regreso not in app.regresos:
            raise PedidoFalso("La dirección de regreso no es de esa aplicación.")

        def mal(codigo: str, detalle: str) -> ErrorConRegreso:
            return ErrorConRegreso(codigo, detalle, self._regresar(regreso, error=codigo, state=p.get("state", "")[:500]))

        if p.get("response_type") != "code":
            raise mal("unsupported_response_type", "Solo se acepta response_type=code.")
        if p.get("code_challenge_method") != "S256" or not _RETO.fullmatch(p.get("code_challenge", "")):
            raise mal("invalid_request", "Hace falta PKCE con S256.")
        if not p.get("state") or len(p["state"]) > 500 or len(p.get("nonce", "")) > 500:
            raise mal("invalid_request", "Falta state, o state o nonce son demasiado largos.")
        alcances = set(p.get("scope", "").split())
        if "openid" not in alcances or not alcances <= app.alcances:
            raise mal("invalid_scope", "Falta openid o se pide algo que la aplicación no tiene permitido.")
        if p.get("prompt") not in (None, "login", "none", "consent"):
            raise mal("invalid_request", "Ese valor de prompt no se acepta.")
        return Pedido(
            app.id,
            regreso,
            tuple(sorted(alcances)),
            p["code_challenge"],
            p["state"],
            p.get("nonce"),
            p.get("prompt"),
            int(self._ahora()),
        )

    def negar(self, pedido: Pedido, codigo: str = "access_denied") -> str:
        return self._regresar(pedido.regreso, error=codigo, state=pedido.estado)

    def debe_entrar(self, pedido: Pedido, sesion: Sesion | None) -> bool:
        return sesion is None or pedido.prompt == "login" and sesion.entro < pedido.creado

    def debe_aceptar(self, pedido: Pedido, sesion: Sesion) -> bool:
        return pedido.prompt == "consent" or not self._c.acordo(sesion.cuenta, pedido.app, set(pedido.alcances))

    # --- 2. Llave regresa a la persona con un código ---

    def dar_codigo(self, pedido: Pedido, sesion: Sesion) -> str:
        if self._cuenta_con_acceso(sesion.cuenta, pedido.app) is None:
            return self.negar(pedido)
        codigo = nuevo()
        datos = {"pedido": asdict(pedido), "cuenta": sesion.cuenta, "sesion": sesion.id, "familia": nuevo()}
        self._e.poner(f"codigo:{huella(codigo)}", json.dumps(datos), VIDA_CODIGO)
        return self._regresar(pedido.regreso, code=codigo, state=pedido.estado)

    def _cuenta_con_acceso(self, cuenta: str, app: str) -> Cuenta | None:
        c = self._c.por_id(cuenta)
        return c if c and c.activa and self._c.roles(cuenta, app) else None

    # --- 3. La aplicación canjea el código ---

    def autenticar_app(self, id_: str, secreto: str | None) -> App:
        app = self.apps.get(id_)
        if app is None or (app.secreto is None) != (not secreto):
            raise ErrorOAuth("invalid_client", "La aplicación no se identificó bien.")
        if app.secreto and not iguales(app.secreto, huella(secreto)):
            raise ErrorOAuth("invalid_client", "La aplicación no se identificó bien.")
        return app

    def canjear(self, app: App, codigo: str, regreso: str, verificador: str) -> dict:
        malo = ErrorOAuth("invalid_grant", "El código no sirve.")
        h = huella(codigo)
        crudo = self._e.leer(f"codigo:{h}")
        if crudo is None:
            raise malo
        d = json.loads(crudo)
        p = Pedido.de_json(json.dumps(d["pedido"]))
        # Primero se comprueba que sea suyo. Si el orden fuera al revés, un código robado y sin su verificador
        # bastaría para sacar a la persona de la aplicación.
        if p.app != app.id or p.regreso != regreso or not _VERIFICADOR.fullmatch(verificador):
            raise malo
        if not iguales(p.reto, reto_pkce(verificador)):
            raise malo
        if not self._e.poner_si_falta(f"usado:{h}", "1", VIDA_CODIGO * 2):
            # Alguien ya lo canjeó: uno de los dos es un ladrón y no se sabe cuál. Se anula todo lo que salió de él.
            self._anular(d["familia"])
            raise malo
        sesion = self._s.viva(d["sesion"])
        if sesion is None:
            raise malo
        relevo = nuevo()
        familia = {"app": app.id, "cuenta": d["cuenta"], "sesion": sesion.id, "alcances": p.alcances, "actual": huella(relevo)}
        self._e.poner(f"familia:{d['familia']}", json.dumps(familia), self._s.quedan(sesion))
        # Si el segundo canje ocurrió justo entre las dos líneas anteriores, la marca ya está puesta.
        if self._e.leer(f"anulada:{d['familia']}"):
            self._e.borrar(f"familia:{d['familia']}")
            raise malo
        return self._entregar(app, d["familia"], familia, sesion, relevo, p.nonce)

    def _anular(self, familia: str) -> None:
        self._e.poner(f"anulada:{familia}", "1", MAXIMO)
        self._e.borrar(f"familia:{familia}")

    # --- 4. La aplicación renueva ---

    def renovar(self, app: App, ficha: str) -> dict:
        malo = ErrorOAuth("invalid_grant", "Hay que volver a entrar.")
        id_, _, secreto = ficha.partition(".")
        crudo = self._e.leer(f"familia:{id_}")
        if crudo is None:
            raise malo
        familia = json.loads(crudo)
        if familia["app"] != app.id:
            raise malo
        sesion = self._s.viva(familia["sesion"])
        if sesion is None:
            self._anular(id_)
            raise malo
        relevo = nuevo()
        siguiente = {**familia, "actual": huella(relevo)}
        # Cada ficha sirve una vez. Si llega una ya usada, o dos a la vez con la misma, alguien tiene una copia.
        if not iguales(familia["actual"], huella(secreto)) or not self._e.cambiar(f"familia:{id_}", crudo, json.dumps(siguiente), self._s.quedan(sesion)):
            self._anular(id_)
            raise malo
        return self._entregar(app, id_, siguiente, sesion, relevo, None)

    def _entregar(self, app: App, id_: str, familia: dict, sesion: Sesion, relevo: str, nonce: str | None) -> dict:
        cuenta = self._cuenta_con_acceso(familia["cuenta"], app.id)
        if cuenta is None:
            self._anular(id_)
            raise ErrorOAuth("invalid_grant", "La cuenta ya no tiene acceso.")
        t, alcances = int(self._ahora()), set(familia["alcances"])
        comunes = {"iss": self.emisor, "sub": cuenta.id, "iat": t, "exp": t + VIDA_ACCESO, "sid": sesion.id}
        roles = {"roles": self._c.roles(cuenta.id, app.id)} if "roles" in alcances else {}
        acceso = {
            **comunes, **roles, "aud": app.audiencia, "client_id": app.id,
            "scope": " ".join(sorted(alcances)), "jti": nuevo(), "familia": id_,
        }  # fmt: skip
        identidad = {
            **comunes, **roles, **self.datos_de(cuenta, alcances),
            "aud": app.id, "auth_time": sesion.entro, "amr": list(sesion.metodos), **({"nonce": nonce} if nonce else {}),
        }  # fmt: skip
        return {
            "access_token": self.llavero.firmar(acceso, "at+jwt"),
            "token_type": "Bearer",
            "expires_in": VIDA_ACCESO,
            "refresh_token": f"{id_}.{relevo}",
            "id_token": self.llavero.firmar(identidad, "JWT"),
            "scope": acceso["scope"],
        }

    @staticmethod
    def datos_de(cuenta: Cuenta, alcances: set[str]) -> dict:
        return {
            **({"name": cuenta.nombre} if "profile" in alcances else {}),
            **({"email": cuenta.correo} if "email" in alcances else {}),
        }

    # --- 5. Preguntar y revocar ---

    def _vigente(self, permiso: str, app: App) -> dict | None:
        try:
            d = Verificador(self.emisor, app.audiencia, {"keys": self.llavero.publicas}, ahora=self._ahora).comprobar(permiso)
        except PermisoInvalido:
            return None
        if self._s.viva(d["sid"]) is None or self._e.leer(f"familia:{d['familia']}") is None:
            return None
        return d if self._cuenta_con_acceso(d["sub"], app.id) else None

    def examinar(self, app: App, permiso: str) -> dict:
        """Respuesta al momento, para operaciones delicadas: el permiso firmado puede seguir vivo hasta cinco minutos."""
        if app.secreto is None:
            raise ErrorOAuth("invalid_client", "Solo para aplicaciones con secreto.")
        d = self._vigente(permiso, app)
        return {"active": True, **{k: d[k] for k in ("sub", "client_id", "scope", "exp", "iat")}} if d else {"active": False}

    def quien_es(self, permiso: str) -> dict | None:
        for app in self.apps.values():
            if d := self._vigente(permiso, app):
                return {"sub": d["sub"], **self.datos_de(self._c.por_id(d["sub"]), set(d["scope"].split()))}
        return None

    def revocar(self, app: App, ficha: str) -> None:
        id_, _, secreto = ficha.partition(".")
        crudo = self._e.leer(f"familia:{id_}")
        # Se exige la ficha completa: el número de familia viaja dentro del permiso de acceso y otros lo ven.
        if crudo and (f := json.loads(crudo))["app"] == app.id and iguales(f["actual"], huella(secreto)):
            self._anular(id_)

"""Entrar con huella, rostro o PIN del dispositivo (WebAuthn). Solo funcionan en el sitio donde se crearon."""

import json
from urllib.parse import urlsplit

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .almacen import Efimero
from .cuentas import Cuenta, Cuentas
from .entrada import NoEntra
from .secretos import huella, nuevo

METODOS = ("hwk", "user", "mfa")  # tener el dispositivo y desbloquearlo ya son dos factores
VIDA = 300
_NO = "No se pudo comprobar la passkey."


class Passkeys:
    def __init__(self, emisor: str, cuentas: Cuentas, efimero: Efimero):
        self._origen, self._sitio = emisor, urlsplit(emisor).hostname
        self._c, self._e = cuentas, efimero

    def opciones_registro(self, cuenta: Cuenta, sesion: str) -> str:
        op = webauthn.generate_registration_options(
            rp_id=self._sitio,
            rp_name="Llave",
            user_id=cuenta.id.encode(),
            user_name=cuenta.correo,
            user_display_name=cuenta.nombre,
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i, _ in self._c.passkeys(cuenta.id)],
        )
        self._e.poner(f"reto-registro:{sesion}", bytes_to_base64url(op.challenge), VIDA)
        return webauthn.options_to_json(op)

    def registrar(self, cuenta: Cuenta, sesion: str, credencial: dict, nombre: str) -> None:
        reto = self._e.tomar(f"reto-registro:{sesion}")
        if reto is None:
            raise NoEntra("Pasó demasiado tiempo. Empieza de nuevo.")
        try:
            v = webauthn.verify_registration_response(
                credential=credencial,
                expected_challenge=base64url_to_bytes(reto),
                expected_rp_id=self._sitio,
                expected_origin=self._origen,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise NoEntra(_NO) from None
        id_ = bytes_to_base64url(v.credential_id)
        if self._c.passkey(id_):
            raise NoEntra("Esa passkey ya está registrada.")
        self._c.guardar_passkey(cuenta.id, id_, v.credential_public_key, v.sign_count, nombre.strip()[:40] or "Mi dispositivo")

    def opciones_entrada(self) -> dict:
        op = webauthn.generate_authentication_options(rp_id=self._sitio, user_verification=UserVerificationRequirement.REQUIRED)
        intento = nuevo()
        self._e.poner(f"reto-entrada:{huella(intento)}", bytes_to_base64url(op.challenge), VIDA)
        return {"intento": intento, "opciones": json.loads(webauthn.options_to_json(op))}

    def entrar(self, intento: str, credencial: dict) -> Cuenta:
        # El reto se consume antes de comprobar: una respuesta copiada no sirve otra vez.
        reto = self._e.tomar(f"reto-entrada:{huella(intento)}")
        id_ = credencial.get("id")
        guardada = self._c.passkey(id_) if isinstance(id_, str) else None
        if reto is None or guardada is None:
            raise NoEntra(_NO)
        de, llave_publica, usos = guardada
        try:
            v = webauthn.verify_authentication_response(
                credential=credencial,
                expected_challenge=base64url_to_bytes(reto),
                expected_rp_id=self._sitio,
                expected_origin=self._origen,
                credential_public_key=llave_publica,
                credential_current_sign_count=usos,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise NoEntra(_NO) from None
        cuenta = self._c.por_id(de)
        if cuenta is None or not cuenta.activa or not self._c.usar_passkey(id_, usos, v.new_sign_count):
            raise NoEntra(_NO)
        return cuenta

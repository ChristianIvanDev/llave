"""Tareas de quien administra: python -m llave --help"""

import argparse
import getpass
import os
import sys
import time
from pathlib import Path

from . import configurar
from .claves import nueva_pem
from .cuentas import ErrorDeCuenta
from .secretos import huella, nuevo


def main() -> int:
    p = argparse.ArgumentParser(prog="python -m llave")
    s = p.add_subparsers(dest="orden", required=True)
    s.add_parser("nueva-clave", help="crea una llave para firmar; la más reciente es la que se usa")
    s.add_parser("nuevo-secreto", help="crea el secreto de una aplicación con servidor")
    c = s.add_parser("crear-cuenta", help="da de alta a una persona; la contraseña se escribe sin que se vea")
    c.add_argument("correo")
    c.add_argument("nombre")
    for orden, ayuda in (("dar-permiso", "le da un rol en una aplicación"), ("quitar-permisos", "le quita todos los roles en una aplicación")):
        o = s.add_parser(orden, help=ayuda)
        o.add_argument("correo")
        o.add_argument("app")
        if orden == "dar-permiso":
            o.add_argument("rol")
    d = s.add_parser("desactivar", help="impide entrar y renovar; los permisos ya dados vencen en cinco minutos")
    d.add_argument("correo")
    a = p.parse_args()

    if a.orden == "nueva-clave":
        carpeta = Path(os.environ.get("LLAVE_CLAVES", "claves"))
        carpeta.mkdir(mode=0o700, exist_ok=True)
        archivo = carpeta / f"{time.strftime('%Y%m%d-%H%M%S')}.pem"
        # «x» falla si ya existe: nunca se pisa una llave.
        with open(os.open(archivo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(nueva_pem())
        print(f"Se creó {archivo}. Reinicia Llave para usarla y no borres la anterior hasta mañana.")
        return 0
    if a.orden == "nuevo-secreto":
        secreto = nuevo()
        print(f"Secreto, para la aplicación:  {secreto}\nsecreto_sha256, para apps.json: {huella(secreto)}")
        return 0

    cuentas = configurar.cuentas()
    if a.orden == "crear-cuenta":
        clave = getpass.getpass("Contraseña: ")
        if clave != getpass.getpass("Otra vez: "):
            print("No coinciden.", file=sys.stderr)
            return 1
        try:
            cuentas.crear(a.correo, a.nombre, clave)
        except ErrorDeCuenta as e:
            print(e, file=sys.stderr)
            return 1
        return 0
    cuenta = cuentas.por_correo(a.correo)
    if cuenta is None:
        print("No hay una cuenta con ese correo.", file=sys.stderr)
        return 1
    if a.orden == "desactivar":
        cuentas.activar(cuenta.id, False)
    elif a.app not in {x.id for x in configurar.apps()}:
        print("Esa aplicación no está en apps.json.", file=sys.stderr)
        return 1
    elif a.orden == "dar-permiso":
        cuentas.dar_permiso(cuenta.id, a.app, a.rol)
    else:
        cuentas.quitar_permisos(cuenta.id, a.app)
    return 0


if __name__ == "__main__":
    sys.exit(main())

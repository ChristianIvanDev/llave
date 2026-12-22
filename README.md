# Llave

Una sola cuenta para entrar a varias aplicaciones, con OAuth 2.1, OpenID Connect, passkeys y segundo factor. Hecho en Python con FastAPI y Redis.

**[Lanza los ataques en tu navegador](https://christianivandev.github.io/llave/)**

![Laboratorio de ataques: una cerradura cuyo perno detiene el acceso copiado](docs/demo.png)

> **Es un proyecto de estudio.** No ha tenido una revisión de seguridad externa. Para una empresa, usa un servicio auditado.

## Qué hace

- Las aplicaciones mandan a la persona a Llave y reciben un permiso firmado. Nunca ven su contraseña.
- Se entra con contraseña y código del teléfono, o con passkey (huella, rostro o PIN).
- Cada persona ve sus sesiones abiertas y las cierra a distancia. Las aplicaciones dejan de renovar el acceso en ese momento.
- Los permisos se dan por aplicación. Sin permiso, no hay acceso aunque la contraseña sea correcta.

## Los ataques que se prueban

| Ataque | Qué lo detiene |
| --- | --- |
| Robar el código que viaja en la dirección | PKCE obligatorio, solo S256 |
| Usar un código dos veces, incluso al mismo tiempo | Un solo uso. Si se repite, se anula todo lo que salió de él |
| Regresar a un sitio falso | La dirección se compara letra por letra |
| Copiar la ficha de renovación | Cada ficha sirve una vez. Si se repite, se anula la familia |
| Alterar un permiso, quitarle la firma o firmarlo con otra llave | ES256 fijo del lado de quien comprueba |
| Presentar una identificación como permiso de acceso | Cada una lleva su tipo y su destinatario |
| Adivinar contraseñas o códigos | Topes que se cuentan antes de comprobar |
| Reusar un código de seis dígitos | Se guarda el último usado |
| Averiguar quién tiene cuenta | Mismo mensaje y mismo trabajo si el correo no existe |
| Mandar formularios desde otro sitio | Se exige el origen propio, con cookie o sin ella |
| Imponer una sesión | Entrar siempre crea una nueva |
| Imitar el sitio para robar una passkey | La passkey solo firma para el sitio donde se creó |
| Repetir una respuesta grabada de una passkey | Cada reto sirve una vez |

Cada prueba que usa el almacén corre dos veces: en memoria y en Redis. En GitHub Actions el Redis es de verdad.

Para saber si las pruebas sirven, quité 36 defensas del código, una por una. Al principio 3 pasaron sin que nadie lo notara, así que reforcé esas pruebas. Ahora detectan las 36.

## Probarlo en tu computadora

Necesitas Python 3.13 o posterior y un Redis.

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt     # en Windows: .venv\Scripts\pip
docker run -d -p 6379:6379 redis:7.2-alpine

python -m llave nueva-clave
python -m llave crear-cuenta ana@ejemplo.mx "Ana"
python -m llave dar-permiso ana@ejemplo.mx almacen capturista
uvicorn --factory llave.configurar:servicio --port 8000
```

Abre `http://localhost:8000` en Chrome, Edge o Firefox; Safari no guarda cookies seguras sin https. Las pruebas no necesitan Redis:

```bash
pip install -r requirements-dev.txt && pytest
```

## Conectar una aplicación

Se agrega en `apps.json`. Si tiene servidor, `python -m llave nuevo-secreto` da el secreto y la huella que se guarda.

```json
{
  "id": "almacen",
  "nombre": "Almacén",
  "regresos": ["https://almacen.ejemplo.mx/regreso"],
  "audiencia": "https://api.almacen.ejemplo.mx"
}
```

Cualquier biblioteca de OpenID Connect encuentra lo demás en `/.well-known/openid-configuration`. Para revisar permisos desde Python:

```python
from llave.verificar import Verificador

datos = Verificador(emisor, "https://api.almacen.ejemplo.mx", jwks).comprobar(permiso)
if "supervisor" not in datos["roles"]:
    ...
```

## Configuración

| Variable | Para qué | Si falta |
| --- | --- | --- |
| `LLAVE_EMISOR` | Dirección pública. Debe ser https | `http://localhost:8000` |
| `LLAVE_REDIS` | Conexión a Redis | `redis://127.0.0.1:6379/0` |
| `LLAVE_DB` | Archivo de cuentas | `llave.db` |
| `LLAVE_CLAVES` | Carpeta con las llaves de firma | `claves` |
| `LLAVE_APPS` | Aplicaciones registradas | `apps.json` |

Detrás de un proxy, inicia uvicorn con `--proxy-headers --forwarded-allow-ips` y la dirección del proxy. Sin eso, todas las personas parecen venir de la misma red y comparten el tope de intentos.

## Lo que no hace

- No recupera contraseñas por correo.
- El secreto del segundo factor se guarda sin cifrar en la base: protege ese archivo.
- Un permiso ya entregado sigue sirviendo hasta cinco minutos después de cerrar la sesión, salvo que la aplicación pregunte en `/examinar`.
- Si Redis se cae, nadie entra ni renueva. Es a propósito.
- Guarda nombres y correos. Quien lo ponga en marcha debe publicar su aviso de privacidad y atender los derechos ARCO.
- SQLite alcanza para un servidor. Para varios haría falta otra base.

El porqué de cada decisión está en [docs/DECISIONES.md](docs/DECISIONES.md).

## Licencia

MIT. Se ofrece tal cual, sin garantía.

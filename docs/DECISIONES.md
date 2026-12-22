# Decisiones

**El código se marca como usado después de comprobar de quién es.** Al revés, cualquiera que viera un código ajeno podría gastarlo sin tener el verificador y sacar a la persona de la aplicación.

**Un código repetido anula todo, aunque el primero haya sido legítimo.** Uno de los dos es un ladrón y no hay forma de saber cuál. Volver a entrar cuesta segundos.

**Dos canjes al mismo tiempo.** El segundo puede llegar cuando el primero ya marcó el código pero aún no guarda la familia. Por eso anular deja una marca, y quien guarda la revisa después. Hay una prueba que provoca ese momento exacto.

**Una aplicación que renueva dos veces a la vez pierde el acceso.** Es el costo de detectar copias. Algunos servicios dan unos segundos de gracia; aquí preferí la regla simple. Las aplicaciones deben renovar desde un solo lugar.

**La sesión se actualiza solo si sigue igual.** Guardar la última visita con un «poner» normal podría revivir una sesión que otra petición acaba de cerrar.

**Los intentos se cuentan antes de comprobar.** Si se contaran después, cien peticiones juntas pasarían antes de que el contador subiera.

**El tope es por cuenta y red, no solo por cuenta.** Con un tope por cuenta, cualquiera dejaría afuera a otra persona fallando a propósito. A cambio, quien tenga muchas redes puede intentar más; contra eso está el segundo factor, que sí tiene tope por cuenta porque para llegar ahí ya hay que saber la contraseña.

**Se revisa el origen también sin cookie.** Si solo se revisara con cookie, otro sitio podría meterte en la cuenta del atacante para que guardes ahí tus datos.

**Dos tipos de permiso.** El de acceso dura cinco minutos y se comprueba sin preguntar a Llave. Para operaciones delicadas, `/examinar` responde al momento.

**Contraseñas con Argon2id y cuatro turnos.** Cada comprobación ocupa 64 MB a propósito. Los turnos evitan que muchas a la vez se acaben la memoria.

**La demostración usa Pyodide 0.29.** La versión más nueva no carga `cryptography` en motores de hace unos meses. Usa el mismo código de `llave/`, con menos memoria por contraseña para que corra en un teléfono. Las defensas se quitan desde `demo/python/puente.py`; el servicio no tiene ningún interruptor para apagarlas.

## Normas consultadas

OAuth 2.1 (borrador), OpenID Connect Core 1.0, RFC 6238 (TOTP), RFC 7009 (revocar), RFC 7636 (PKCE), RFC 7638 (nombre de la llave), RFC 7662 (examinar), RFC 9068 (permisos firmados), RFC 9207 (emisor en la respuesta), RFC 9700 (buenas prácticas) y WebAuthn.

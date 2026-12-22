// Pide la passkey al navegador. Quien comprueba la respuesta es el servidor.
const enviar = async (ruta, datos = {}) => {
  const r = await fetch(ruta, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(datos) });
  const cuerpo = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof cuerpo.detail === 'string' ? cuerpo.detail : 'No se pudo. Inténtalo de nuevo.');
  return cuerpo;
};

function preparar(id, accion) {
  const caja = document.getElementById(id);
  if (!caja || !window.PublicKeyCredential?.parseRequestOptionsFromJSON) return;
  caja.hidden = false;
  const [boton, error] = [caja.querySelector('button'), caja.querySelector('.error')];
  boton.addEventListener('click', async () => {
    boton.disabled = true;
    error.hidden = true;
    try {
      location.assign((await accion(caja)).a);
    } catch (e) {
      // NotAllowedError: la persona canceló o se acabó el tiempo.
      error.textContent = e.name === 'NotAllowedError' ? 'Se canceló.' : e.message;
      error.hidden = false;
      boton.disabled = false;
    }
  });
}

preparar('con-passkey', async (caja) => {
  const { intento, opciones } = await enviar('/passkey/opciones');
  const c = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(opciones) });
  return enviar('/passkey/entrar', { intento, credencial: c.toJSON(), pedido: caja.dataset.pedido });
});

preparar('nueva-passkey', async () => {
  const c = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(await enviar('/cuenta/passkey/opciones')) });
  return enviar('/cuenta/passkey/guardar', { credencial: c.toJSON(), nombre: navigator.userAgentData?.platform ?? '' });
});

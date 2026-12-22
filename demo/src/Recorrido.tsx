import { useEffect, useState, type FormEvent } from 'react';
import type { Donde, Estado, EstadoApp, Servicio } from './servicio';

export function Recorrido({ servicio }: { servicio: Servicio | null }) {
  const [estado, setEstado] = useState<Estado | null>(null);
  const [error, setError] = useState('');
  const [codigo, setCodigo] = useState('');
  const [tel, setTel] = useState({ codigo: '······', quedan: 30 });

  useEffect(() => {
    if (!servicio) return;
    setEstado(servicio.estado());
    const ver = () => setTel(servicio.telefono());
    ver();
    const t = setInterval(ver, 1000);
    return () => clearInterval(t);
  }, [servicio]);

  const hacer = (f: () => unknown) => { f(); setEstado(servicio!.estado()); };
  const conClave = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const clave = String(new FormData(e.currentTarget).get('clave'));
    hacer(() => setError(servicio!.conClave(clave)));
  };
  const conCodigo = (e: FormEvent) => {
    e.preventDefault();
    hacer(() => setError(servicio!.conCodigo(codigo)));
    setCodigo('');
  };

  const ventana = (a: EstadoApp) => (
    <article key={a.donde + a.id} className={`app ${a.abierta ? 'abierta' : ''}`}>
      <h4>{a.nombre}</h4>
      {a.permiso ? (
        <>
          <p>Ana entró como <strong>{a.permiso.roles.join(', ')}</strong>.</p>
          <button type="button" onClick={() => hacer(() => servicio!.renovar(a.donde, a.id))}>Renovar acceso</button>
        </>
      ) : (
        <>
          <p>{a.aviso ? 'Llave ya no le renueva el acceso. Hay que volver a entrar.' : 'Sin entrar.'}</p>
          <button type="button" disabled={a.donde === 'telefono' || !estado?.dentro} onClick={() => hacer(() => servicio!.abrir(a.donde, a.id))}>Entrar con Llave</button>
        </>
      )}
    </article>
  );
  const de = (d: Donde) => estado?.apps.filter((a) => a.donde === d) ?? [];

  return (
    <section className="recorrido" aria-labelledby="t-rec">
      <h2 id="t-rec">Entra como Ana</h2>
      <p className="intro">Entra una vez y abre las dos aplicaciones sin volver a escribir nada. Luego cierra la sesión del teléfono desde aquí y pide renovar allá: ya no podrá.</p>
      <div className="escena">
        <div className="panel">
          <h3>Llave</h3>
          {!estado ? <p>Preparando Python…</p> : estado.dentro ? (
            <>
              <p>Sesiones abiertas de Ana</p>
              <ul className="sesiones">
                {estado.sesiones.map((s) => (
                  <li key={s.id}>
                    <span>{s.nombre}</span>
                    {!s.actual && <button type="button" onClick={() => hacer(() => servicio!.cerrar(s.id))}>Cerrar sesión</button>}
                  </li>
                ))}
              </ul>
            </>
          ) : estado.pendiente ? (
            <form onSubmit={conCodigo}>
              <label>Código del teléfono<input name="codigo" inputMode="numeric" autoComplete="off" value={codigo} onChange={(e) => setCodigo(e.target.value)} required maxLength={20} /></label>
              <button className="fuerte">Continuar</button>
            </form>
          ) : (
            <form onSubmit={conClave}>
              <p>{servicio!.correo}</p>
              <label>Contraseña<input name="clave" type="text" autoComplete="off" spellCheck={false} defaultValue={servicio!.clave} required maxLength={128} /></label>
              <button className="fuerte">Entrar</button>
            </form>
          )}
          {error && <p className="error" role="alert">{error}</p>}
        </div>
        <div className="equipo">
          <h3>Computadora de Ana</h3>
          {de('computadora').map(ventana)}
        </div>
        <div className="equipo telefono">
          <h3>Teléfono de Ana</h3>
          {de('telefono').filter((a) => a.id === 'almacen').map(ventana)}
          <div className="codigos"><span>Código de Llave</span><output>{tel.codigo.slice(0, 3)} {tel.codigo.slice(3)}</output><progress max={30} value={tel.quedan} aria-label={`Cambia en ${tel.quedan} segundos`} /></div>
        </div>
      </div>
    </section>
  );
}

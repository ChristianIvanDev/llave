import { useState, type CSSProperties } from 'react';
import { ATAQUES } from './ataques';
import { Cerradura } from './Cerradura';
import type { Ataque, Resultado, Servicio } from './servicio';

const QUIEN = { ana: 'Ana', ladron: 'Atacante', llave: 'Llave' } as const;

export function Laboratorio({ servicio }: { servicio: Servicio | null }) {
  const [elegido, setElegido] = useState<Ataque>('codigo_robado');
  const [quitadas, setQuitadas] = useState<ReadonlySet<Ataque>>(new Set());
  const [intento, setIntento] = useState<(Resultado & { n: number }) | null>(null);
  const [ocupado, setOcupado] = useState(false);
  const a = ATAQUES.find((x) => x.id === elegido)!;
  const puesta = !quitadas.has(elegido);

  const elegir = (id: Ataque) => { setElegido(id); setIntento(null); };
  const cambiar = () => {
    const q = new Set(quitadas);
    if (puesta) q.add(elegido); else q.delete(elegido);
    setQuitadas(q);
    setIntento(null);
  };
  const atacar = () => {
    if (!servicio) return;
    setOcupado(true);
    setIntento(null);
    // Deja pintar el botón antes de ocupar el hilo con las contraseñas.
    setTimeout(() => {
      const r = servicio.atacar(elegido, puesta);
      setIntento((v) => ({ ...r, n: (v?.n ?? 0) + Date.now() }));
      setOcupado(false);
    }, 40);
  };

  return (
    <section className="laboratorio" aria-labelledby="t-lab">
      <h2 id="t-lab" className="oculto">Laboratorio de ataques</h2>
      <div className="lista-ataques" role="radiogroup" aria-label="Ataque">
        {ATAQUES.map((x) => (
          <label key={x.id} className={x.id === elegido ? 'elegido' : ''}>
            <input type="radio" name="ataque" checked={x.id === elegido} disabled={ocupado} onChange={() => elegir(x.id)} />
            <span>{x.nombre}</span>
            {quitadas.has(x.id) && <small>sin defensa</small>}
          </label>
        ))}
      </div>
      <div className="mesa">
        <Cerradura elegido={elegido} puesta={puesta} intento={intento} />
        <div className="ficha">
          <p className="tiene">{a.tiene}</p>
          <label className="interruptor">
            <input type="checkbox" role="switch" checked={puesta} disabled={ocupado} onChange={cambiar} />
            <span><strong>{a.defensa}</strong><small>{a.norma} · {puesta ? 'defensa puesta' : 'defensa quitada'}</small></span>
          </label>
          <button type="button" className="atacar" onClick={atacar} disabled={!servicio || ocupado}>
            {!servicio ? 'Preparando Python…' : ocupado ? 'Atacando…' : 'Lanzar el ataque'}
          </button>
        </div>
        <div className="relato" aria-live="polite">
          {!intento ? (
            <p className="pista">Cada ataque se topa con un perno distinto. Si ese perno cruza la línea punteada, el cilindro no se mueve y el ataque no pasa.</p>
          ) : (
            <>
              <ol key={intento.n}>
                {intento.pasos.map((p, i) => (
                  <li key={i} className={p.quien} style={{ '--i': i } as CSSProperties}>
                    <b>{QUIEN[p.quien]}</b>
                    <div><p>{p.texto}</p>{p.dato && <code>{p.dato}</code>}</div>
                  </li>
                ))}
              </ol>
              <p key={`v${intento.n}`} className={`veredicto ${intento.entro ? 'mal' : 'bien'}`} style={{ '--i': intento.pasos.length } as CSSProperties}>
                {intento.entro ? 'El ataque funcionó. Eso es lo que evita esta defensa.' : 'Ataque detenido.'}
              </p>
            </>
          )}
        </div>
      </div>
    </section>
  );
}

import type { Ataque } from './servicio';
import { ATAQUES } from './ataques';

interface Props { elegido: Ataque; puesta: boolean; intento: { n: number; entro: boolean } | null }

const PASO = 78;
const CORTE = 118; // la línea que ningún perno debe cruzar para que el cilindro se mueva
const ALTOS = [44, 58, 38, 52, 46, 60];

/** Corte de una cerradura: cada ataque se topa con un perno, su defensa. Los demás no le estorban y se ven levantados. */
export function Cerradura({ elegido, puesta, intento }: Props) {
  const estado = !intento ? '' : intento.entro ? ' abre' : ' traba';
  return (
    <svg className={`cerradura${estado}`} key={intento?.n ?? 0} viewBox="0 0 560 250" aria-hidden="true">
      <rect className="caja" x="6" y="6" width="548" height="238" rx="18" />
      {ATAQUES.map((a, i) => <rect key={a.id} className="hueco" x={58 + i * PASO} y="22" width="34" height={CORTE - 22} rx="4" />)}
      <g className="cilindro">
        <rect className="nucleo" x="24" y={CORTE} width="500" height="106" rx="8" />
        {ATAQUES.map((a, i) => <rect key={a.id} className="hueco" x={58 + i * PASO} y={CORTE} width="34" height={ALTOS[i] + 8} rx="4" />)}
        <path className="llave-metal" d={`M24 ${CORTE + 92}H508L524 ${CORTE + 82}V${CORTE + 74}` + ATAQUES.map((_, k) => {
          const i = 5 - k;
          const x = 58 + i * PASO;
          return `L${x + 40} ${CORTE + 74}L${x + 26} ${CORTE + ALTOS[i] + 4}H${x + 8}L${x - 6} ${CORTE + 74}`;
        }).join('') + `H24Z`} />
        {ATAQUES.map((a, i) => (
          <rect key={a.id} className={`perno-bajo${a.id === elegido ? ' elegido' : ''}`} x={61 + i * PASO} y={CORTE + 3} width="28" height={ALTOS[i] - 2} rx="5" />
        ))}
      </g>
      {ATAQUES.map((a, i) => {
        const fuera = a.id !== elegido || !puesta;
        return (
          <g key={a.id} className={`perno${a.id === elegido ? ' elegido' : ''}${fuera ? ' fuera' : ''}`}>
            <path className="resorte" d={`M${68 + i * PASO} 26l14 5-14 5 14 5-14 5 14 5`} />
            <rect className="perno-alto" x={61 + i * PASO} y="54" width="28" height="82" rx="5" />
          </g>
        );
      })}
      <line className="corte" x1="24" x2="536" y1={CORTE} y2={CORTE} />
    </svg>
  );
}

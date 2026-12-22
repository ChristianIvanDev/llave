/** Carga Python y le entrega los mismos archivos del servicio. */
import { loadPyodide } from 'pyodide';

const paquete = import.meta.glob(
  ['../../llave/{__init__,almacen,secretos,totp,cuentas,sesiones,entrada,claves,oauth,verificar}.py'],
  { query: '?raw', import: 'default', eager: true },
) as Record<string, string>;
const apoyo = import.meta.glob('../python/*.py', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

export type Ataque = 'codigo_robado' | 'regreso_falso' | 'ficha_copiada' | 'permiso_alterado' | 'adivinar' | 'codigo_visto';
export interface Paso { quien: 'ana' | 'ladron' | 'llave'; texto: string; dato: string }
export interface Resultado { entro: boolean; pasos: Paso[] }
export type Donde = 'computadora' | 'telefono';
export interface Permiso { sub: string; aud: string; roles: string[]; iat: number; exp: number }
export interface EstadoApp { donde: Donde; id: string; nombre: string; abierta: boolean; aviso: string; permiso: Permiso | null }
export interface Estado {
  dentro: boolean;
  pendiente: boolean;
  sesiones: { id: string; nombre: string; actual: boolean; metodos: string[] }[];
  apps: EstadoApp[];
}

export interface Servicio {
  clave: string;
  correo: string;
  atacar(cual: Ataque, defensa: boolean): Resultado;
  /** Devuelven el mensaje de error, o vacío si pasó. */
  conClave(clave: string): string;
  conCodigo(codigo: string): string;
  telefono(): { codigo: string; quedan: number };
  abrir(donde: Donde, app: string): boolean;
  renovar(donde: Donde, app: string): boolean;
  cerrar(id: string): boolean;
  estado(): Estado;
}

export async function abrirServicio(base: string, interprete = base): Promise<Servicio> {
  const py = await loadPyodide({ indexURL: interprete, packageBaseUrl: base });
  await py.loadPackage(['cryptography', 'argon2-cffi', 'sqlite3', 'ssl', `${base}pyjwt-2.15.1-py3-none-any.whl`], { messageCallback: () => {} });
  const poner = (archivos: Record<string, string>, carpeta: string) => {
    py.FS.mkdirTree(carpeta);
    for (const [ruta, texto] of Object.entries(archivos)) py.FS.writeFile(`${carpeta}/${ruta.split('/').pop()}`, texto);
  };
  poner(paquete, '/app/llave');
  poner(apoyo, '/app');
  // El aviso es sobre el OpenSSL que trae Pyodide; el servicio usa uno actual.
  py.runPython("import sys, warnings; sys.path.insert(0, '/app'); warnings.filterwarnings('ignore', message='You are using OpenSSL')");
  const puente = py.pyimport('puente');
  const d = puente.Demo();
  return {
    clave: puente.CLAVE,
    correo: puente.CORREO,
    atacar: (cual, defensa) => JSON.parse(puente.atacar(cual, defensa)),
    conClave: (clave) => d.con_clave(clave),
    conCodigo: (codigo) => d.con_codigo(codigo),
    telefono: () => JSON.parse(d.telefono()),
    abrir: (donde, app) => d.abrir(donde, app),
    renovar: (donde, app) => d.renovar(donde, app),
    cerrar: (id) => d.cerrar(id),
    estado: () => JSON.parse(d.estado()),
  };
}

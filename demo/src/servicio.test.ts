import { fileURLToPath } from 'node:url';
import { beforeAll, expect, test } from 'vitest';
import { abrirServicio, type Ataque, type Servicio } from './servicio';
import { ATAQUES } from './ataques';

let s: Servicio;
beforeAll(async () => {
  const carpeta = (r: string) => fileURLToPath(new URL(r, import.meta.url));
  // Node leería el intérprete copiado como módulo; el de node_modules es el mismo archivo.
  s = await abrirServicio(carpeta('../public/pyodide/'), carpeta('../node_modules/pyodide/'));
}, 60_000);

test.each(ATAQUES.map((a) => a.id))('%s: la defensa lo detiene y sin ella entra', (id: Ataque) => {
  expect(s.atacar(id, true).entro).toBe(false);
  expect(s.atacar(id, false).entro).toBe(true);
}, 30_000);

test('entrar, abrir las dos aplicaciones y cerrar el teléfono', () => {
  expect(s.conClave('no es la contraseña')).not.toBe('');
  expect(s.conClave(s.clave)).toBe('');
  expect(s.conCodigo(s.telefono().codigo)).toBe('');
  expect(s.abrir('computadora', 'almacen') && s.abrir('computadora', 'reportes')).toBe(true);
  const telefono = s.estado().sesiones.find((x) => !x.actual)!;
  expect(s.cerrar(telefono.id)).toBe(true);
  expect(s.renovar('telefono', 'almacen')).toBe(false);
  expect(s.estado().apps.map((a) => a.abierta)).toEqual([true, true, false, false]);
}, 30_000);

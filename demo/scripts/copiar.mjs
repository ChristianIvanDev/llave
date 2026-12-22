// Deja junto a la página el intérprete de Python (Pyodide) y los paquetes que usa Llave.
// Solo se descargan al construir, y se rechazan si su huella no es la esperada. La página publicada no pide nada a otro sitio.
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const de = fileURLToPath(new URL('../node_modules/pyodide/', import.meta.url));
const a = fileURLToPath(new URL('../public/pyodide/', import.meta.url));
mkdirSync(a, { recursive: true });
for (const f of readdirSync(de)) if (/^(pyodide\.asm\.|python_stdlib\.zip$|pyodide-lock\.json$)/.test(f)) copyFileSync(de + f, a + f);

const { packages } = JSON.parse(readFileSync(de + 'pyodide-lock.json', 'utf8'));
// La 0.29 y no la más nueva: aquella no carga cryptography en motores de hace unos meses.
const { version } = JSON.parse(readFileSync(de + 'package.json', 'utf8'));
const PYJWT = 'pyjwt-2.15.1-py3-none-any.whl';
const paquetes = [
  { archivo: PYJWT, url: `https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/${PYJWT}`, huella: '42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193' },
];
const vistos = new Set();
const agregar = (nombre) => {
  if (vistos.has(nombre)) return;
  vistos.add(nombre);
  const p = packages[nombre];
  paquetes.push({ archivo: p.file_name, url: `https://cdn.jsdelivr.net/pyodide/v${version}/full/${p.file_name}`, huella: p.sha256 });
  p.depends.forEach(agregar);
};
['cryptography', 'argon2-cffi', 'sqlite3', 'ssl'].forEach(agregar);

const huellaDe = (datos) => createHash('sha256').update(datos).digest('hex');
await Promise.all(paquetes.map(async ({ archivo, url, huella }) => {
  if (existsSync(a + archivo) && huellaDe(readFileSync(a + archivo)) === huella) return;
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${archivo}: respuesta ${r.status}`);
  const datos = Buffer.from(await r.arrayBuffer());
  if (huellaDe(datos) !== huella) throw new Error(`${archivo}: la huella no coincide`);
  writeFileSync(a + archivo, datos);
}));

import { useEffect, useState } from 'react';
import { Aviso, abrirDescargo } from './Aviso';
import { Laboratorio } from './Laboratorio';
import { Recorrido } from './Recorrido';
import { abrirServicio, type Servicio } from './servicio';

const REPO = 'https://github.com/ChristianIvanDev/llave';

export function App() {
  const [servicio, setServicio] = useState<Servicio | null>(null);
  const [fallo, setFallo] = useState(false);

  useEffect(() => {
    let vivo = true;
    abrirServicio(new URL('pyodide/', document.baseURI).href).then(
      (s) => { if (vivo) setServicio(s); },
      (e) => { console.error(e); if (vivo) setFallo(true); },
    );
    return () => { vivo = false; };
  }, []);

  return (
    <>
      <header className="arriba">
        <span className="marca"><img src="favicon.svg" width="34" height="34" alt="" />Llave</span>
        <a href={REPO}>Código en GitHub</a>
      </header>
      <main>
        <div className="portada">
          <h1>Una cuenta para varias aplicaciones. Intenta entrar sin permiso.</h1>
          <p>Seis ataques conocidos contra un inicio de sesión hecho en Python. Lánzalos con la defensa puesta y luego quítala para ver qué evitaba. Corre el mismo código del servicio, dentro de tu navegador.</p>
        </div>
        {fallo && <p className="fallo" role="alert">Tu navegador no pudo cargar Python. Prueba con una versión reciente de Chrome, Edge, Firefox o Safari.</p>}
        <Laboratorio servicio={servicio} />
        <Recorrido servicio={servicio} />
        <section className="detras" aria-labelledby="t-det">
          <h2 id="t-det">Qué tiene el servicio y qué no</h2>
          <div>
            <p>El servicio completo usa FastAPI, guarda las cuentas en SQLite y lo pasajero en Redis. Habla OAuth 2.1 y OpenID Connect, así que otras aplicaciones se conectan con bibliotecas comunes.</p>
            <p>También acepta passkeys: huella, rostro o PIN en lugar de contraseña. No están en esta página porque se comprueban en un servidor; en el repositorio se prueban con un teléfono simulado que también intenta hacer trampa.</p>
            <p>No tiene recuperación de contraseña por correo ni una revisión de seguridad externa. Es un proyecto de estudio: para una empresa, usa un servicio auditado.</p>
          </div>
        </section>
      </main>
      <footer>
        <p>Hecho por Christian Ivan Espinoza Gaytan. Ana, las aplicaciones y los datos son ficticios.</p>
        <button type="button" className="enlace-descargo" onClick={abrirDescargo}>Descargo de responsabilidad</button>
      </footer>
      <Aviso
        clave="llave:descargo:v1"
        nombre="Llave"
        especificos={[
          <><strong>Es un proyecto de estudio, no un servicio auditado.</strong> Que resista estos ataques no significa que resista todos.</>,
          <><strong>No escribas contraseñas reales.</strong> La cuenta de Ana ya trae la suya.</>,
          <><strong>Los ataques solo van contra esta copia.</strong> Probarlos en sistemas ajenos sin permiso es delito en muchos países.</>,
        ]}
        fuenteOficial="una revisión de seguridad independiente"
      />
    </>
  );
}

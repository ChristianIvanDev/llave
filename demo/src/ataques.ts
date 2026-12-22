import type { Ataque } from './servicio';

export interface Ficha { id: Ataque; nombre: string; tiene: string; defensa: string; norma: string }

export const ATAQUES: Ficha[] = [
  { id: 'codigo_robado', nombre: 'Código robado', tiene: 'El atacante consiguió el código con que Ana está entrando.', defensa: 'Pedir un verificador que nunca sale del navegador de Ana', norma: 'PKCE, RFC 7636' },
  { id: 'regreso_falso', nombre: 'Enlace que regresa a otro sitio', tiene: 'El atacante logra que Ana abra un enlace suyo.', defensa: 'Comparar la dirección de regreso letra por letra', norma: 'OAuth 2.1' },
  { id: 'ficha_copiada', nombre: 'Acceso copiado', tiene: 'El atacante copió la ficha que renueva el acceso de Ana.', defensa: 'Cada ficha sirve una sola vez', norma: 'RFC 9700' },
  { id: 'permiso_alterado', nombre: 'Permiso alterado', tiene: 'El atacante tiene un permiso real y le cambia el rol.', defensa: 'Revisar la firma en cada aplicación', norma: 'ES256, RFC 9068' },
  { id: 'adivinar', nombre: 'Adivinar la contraseña', tiene: 'El atacante tiene el correo de Ana y una lista de contraseñas.', defensa: 'Cinco intentos por cuenta y red cada 15 minutos', norma: 'OWASP' },
  { id: 'codigo_visto', nombre: 'Código del teléfono visto', tiene: 'El atacante vio la contraseña y los seis dígitos de Ana.', defensa: 'Cada código sirve una sola vez', norma: 'TOTP, RFC 6238' },
];

# MySpace en línea

Tu réplica de MySpace convertida en una página web real: cualquier persona puede **crear su cuenta, iniciar sesión y editar su perfil**, y además comentar, subir fotos y música, escribir en el blog y chatear (con grupos).

## Qué cambió respecto a tu archivo HTML

| Antes (un solo archivo) | Ahora |
|---|---|
| Los datos vivían en el navegador de cada persona | Los datos viven en una base de datos PostgreSQL en el servidor |
| Contraseñas verificadas en la pantalla | Contraseñas verificadas en el servidor y guardadas con `scrypt` |
| Había una **administradora** que podía entrar como cualquier usuario, cambiar claves y borrar perfiles | **Eliminada por completo.** No existe en el código, ni en la base de datos, ni en la API |
| El login listaba a todos los usuarios | El login pide usuario y contraseña |
| «Respaldo / Importar» | Quitado (permitía escribir datos ajenos) |

### Privacidad: lo que el servidor garantiza
- Nadie puede entrar como otra persona ni cambiar su contraseña.
- Solo puedes editar **tu** perfil; solo borras **tus** fotos, blog y comentarios (o los que recibes).
- Los mensajes (y grupos) solo los reciben quien los envía/recibe o los miembros del grupo.
- Las listas de bloqueados de los demás no se ven.
- Eliminar tu cuenta borra todo lo tuyo.

### Honestidad sobre los límites
- Los mensajes **no están cifrados de extremo a extremo**. Quien controle la cuenta de Render o la base de datos puede, técnicamente, leer la base. Por eso la página avisa que no se envíen contraseñas ni datos sensibles. Si vas a alojar el sitio para otras personas, dilo claramente y no mires esos datos.
- No hay recuperación de contraseña (no hay correo electrónico en el sitio).

## Probarlo en tu computador (opcional)

Necesitas [Node.js 18+](https://nodejs.org).

```bash
npm install
npm start
# abre http://localhost:3000
```
Sin `DATABASE_URL` usa una base temporal en la carpeta `data/` (solo para pruebas).

Pruebas automáticas del servidor: `npm test`.

## Publicarlo: GitHub + Render

### 1. Subir a GitHub
1. Crea un repositorio vacío en https://github.com/new (puede ser privado).
2. En esta carpeta:
   ```bash
   git init
   git add .
   git commit -m "MySpace en línea"
   git branch -M main
   git remote add origin https://github.com/TU_USUARIO/TU_REPO.git
   git push -u origin main
   ```
   El `.gitignore` ya evita subir `node_modules`, `data` y `.env`.

### 2. Desplegar en Render
1. Entra a https://dashboard.render.com → **New → Blueprint**.
2. Conecta tu repositorio. Render lee `render.yaml` y crea el servidor web **y** la base de datos.
3. Pulsa **Apply**. En unos minutos tendrás una dirección `https://myspace-online-xxxx.onrender.com`.
4. Cada `git push` a `main` vuelve a desplegar solo.

Si prefieres hacerlo a mano: crea un **PostgreSQL** y un **Web Service** (Build: `npm install`, Start: `npm start`), y define estas variables en el servicio web:

| Variable | Valor |
|---|---|
| `NODE_ENV` | `production` |
| `DATABASE_URL` | la *Internal Database URL* de tu base |
| `SESSION_SECRET` | una frase larga y aleatoria (mín. 16 caracteres) |

## ⚠️ Plan gratuito de Render: lo que debes saber
- **La base de datos gratis expira a los 30 días** y no tiene copias de seguridad. Para algo que quieras conservar, pasa la base a un plan de pago (en 2026 ronda 6 USD/mes) o migra los datos antes de que expire.
- El servicio web gratis **se duerme tras 15 minutos sin visitas**; la primera visita tarda ~1 minuto en despertarlo.
- La base gratis tiene **1 GB**. La música y los fondos se guardan ahí.

## Ajustes opcionales (variables de entorno)
| Variable | Por defecto | Para qué |
|---|---|---|
| `REGISTRATION` | abierto | Pon `closed` para impedir nuevas cuentas |
| `MAX_USERS` | 2000 | Tope de usuarios |
| `MAX_ASSET_MB` | 12 | Tamaño máximo por canción/imagen de fondo |
| `USER_QUOTA_MB` | 60 | Espacio total de archivos por persona |
| `PGSSLMODE` | — | `disable` si tu base no usa SSL |

## Estructura
```
server.js     servidor, cuentas, permisos y API
store.js      almacenamiento (PostgreSQL / memoria para pruebas)
validate.js   limpieza y validación de todo lo que llega del navegador
public/index.html   tu página, adaptada
render.yaml   configuración de Render
test/         pruebas automáticas
```

## Pensado para grupos pequeños
La página consulta cambios cada pocos segundos (no usa websockets). Funciona bien para decenas de usuarios; para miles habría que paginar los datos y guardar las fotos de perfil como archivos.

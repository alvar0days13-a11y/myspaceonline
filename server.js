'use strict';
/*
 * Servidor de la réplica de MySpace.
 * Solo usa módulos de Node, más "pg" para PostgreSQL.
 *
 * Idea clave: el navegador NUNCA decide quién es el usuario ni qué puede ver.
 * Todo permiso se comprueba aquí. No existe ninguna cuenta de administrador
 * ni forma de entrar como otra persona: nadie (ni quien aloja el sitio desde
 * la propia aplicación) puede leer mensajes ajenos ni cambiar claves ajenas.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');

/* .env opcional (solo desarrollo local, sin dependencias) */
try {
  fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split('\n').forEach((l) => {
    const m = l.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !l.trim().startsWith('#') && process.env[m[1]] === undefined) process.env[m[1]] = m[2];
  });
} catch (e) { /* sin .env */ }

const { createStore } = require('./store');
const V = require('./validate');

const PROD = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT) || 3000;
const SECRET = process.env.SESSION_SECRET || (PROD ? '' : 'solo-para-desarrollo-local');
if (!SECRET || SECRET.length < 16) {
  console.error('ERROR: define SESSION_SECRET (mínimo 16 caracteres).');
  process.exit(1);
}
const MAX_USERS = Number(process.env.MAX_USERS) || 2000;
const REGISTRATION_OPEN = process.env.REGISTRATION !== 'closed';
const MAX_ASSET = (Number(process.env.MAX_ASSET_MB) || 12) * 1024 * 1024;
const USER_QUOTA = (Number(process.env.USER_QUOTA_MB) || 60) * 1024 * 1024;
const COLLECTIONS = ['profiles', 'comments', 'photos', 'blog', 'msgs', 'groups'];

const store = createStore();
const scrypt = promisify(crypto.scrypt);
const INDEX = path.join(__dirname, 'public', 'index.html');
let indexCache = null;

/* ------------------------------------------------------------ Utilidades */
function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body);
  const payload = isBuf ? body : JSON.stringify(body);
  res.writeHead(status, Object.assign({
    'Content-Type': isBuf ? 'application/octet-stream' : 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  }, headers));
  res.end(payload);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > limit) { reject(V.bad('El archivo es demasiado grande', 413)); return; }
    const chunks = [];
    let size = 0;
    let tooBig = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { tooBig = true; return; }
      chunks.push(c);
    });
    req.on('end', () => (tooBig ? reject(V.bad('El archivo es demasiado grande', 413)) : resolve(Buffer.concat(chunks))));
    req.on('error', reject);
  });
}
async function readJson(req, limit = 2 * 1024 * 1024) {
  const buf = await readBody(req, limit);
  if (!buf.length) return {};
  try { return JSON.parse(buf.toString('utf8')); } catch (e) { throw V.bad('JSON inválido'); }
}

function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (PROD) res.setHeader('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
}
const PAGE_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

/* Límite de intentos en memoria (suficiente para un servidor pequeño) */
const buckets = new Map();
function hit(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset < now) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
  b.n++;
  return b.n <= max;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (b.reset < now) buckets.delete(k); }, 60000).unref();
function clientIp(req) {
  const xf = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xf || req.socket.remoteAddress || 'ip';
}
function limitOrThrow(key, max, windowMs, msg) {
  if (!hit(key, max, windowMs)) throw V.bad(msg || 'Demasiados intentos. Espera un momento.', 429);
}

/* --------------------------------------------------- Contraseñas y sesión */
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt, 64);
  return 's1$' + salt.toString('hex') + '$' + key.toString('hex');
}
async function checkPw(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 's1') return false;
  const key = await scrypt(pw, Buffer.from(parts[1], 'hex'), 64);
  const want = Buffer.from(parts[2], 'hex');
  return want.length === key.length && crypto.timingSafeEqual(want, key);
}
const DUMMY_HASH = 's1$' + '00'.repeat(16) + '$' + '00'.repeat(64);
const pwTag = (stored) => crypto.createHash('sha256').update(String(stored)).digest('hex').slice(0, 12);

function sign(obj) {
  const b = Buffer.from(JSON.stringify(obj)).toString('base64url');
  return b + '.' + crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
}
function unsign(tok) {
  const i = String(tok || '').lastIndexOf('.');
  if (i < 1) return null;
  const b = tok.slice(0, i);
  const mac = crypto.createHmac('sha256', SECRET).update(b).digest();
  let given;
  try { given = Buffer.from(tok.slice(i + 1), 'base64url'); } catch (e) { return null; }
  if (given.length !== mac.length || !crypto.timingSafeEqual(given, mac)) return null;
  try { return JSON.parse(Buffer.from(b, 'base64url').toString('utf8')); } catch (e) { return null; }
}
function parseCookies(h) {
  const out = {};
  String(h || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  return out;
}
function setSession(res, user, remember) {
  const days30 = 30 * 24 * 3600;
  const ttl = remember ? days30 : 12 * 3600;
  const tok = sign({ u: user.id, e: Date.now() + ttl * 1000, s: pwTag(user.pw), r: remember ? 1 : 0 });
  const attrs = ['ms_sid=' + tok, 'Path=/', 'HttpOnly', 'SameSite=Lax'];
  if (PROD) attrs.push('Secure');
  if (remember) attrs.push('Max-Age=' + days30);
  res.setHeader('Set-Cookie', attrs.join('; '));
}
function clearSession(res) {
  res.setHeader('Set-Cookie', 'ms_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' + (PROD ? '; Secure' : ''));
}
async function currentUser(req) {
  const t = unsign(parseCookies(req.headers.cookie).ms_sid);
  if (!t || !t.u || t.e < Date.now()) return null;
  const u = await store.getUserById(t.u);
  if (!u || pwTag(u.pw) !== t.s) return null;
  u.remember = !!t.r;
  return u;
}
async function requireUser(req) {
  const u = await currentUser(req);
  if (!u) throw V.bad('Inicia sesión para continuar', 401);
  return u;
}
const publicUser = (u) => ({ uid: u.id, name: u.name });

/* ------------------------------------------------------- Reglas de datos */
const forbidden = (m) => V.bad(m || 'No tienes permiso para hacer eso', 403);

async function groupIdsOf(me) {
  const gs = await store.listDocs('groups');
  return new Set(gs.filter((g) => (g.data.members || []).includes(me)).map((g) => g.id));
}

async function listFor(col, me) {
  const docs = await store.listDocs(col);
  if (col === 'msgs') {
    const mine = await groupIdsOf(me);
    return docs.filter((d) => d.data.from === me || d.data.to === me || (d.data.g && mine.has(d.data.g)));
  }
  if (col === 'groups') return docs.filter((d) => (d.data.members || []).includes(me));
  if (col === 'profiles') {
    // Nadie ve la lista de bloqueados de otra persona; solo si ESA persona te bloqueó a ti.
    return docs.map((d) => (d.id === me ? d : {
      id: d.id,
      data: Object.assign({}, d.data, { blocked: (d.data.blocked || []).includes(me) ? [me] : [] }),
    }));
  }
  return docs;
}

async function userExists(id) { return !!(await store.getUserById(id)); }

async function putProfile(me, id, input) {
  if (id !== me.id) throw forbidden('Solo puedes editar tu propio perfil');
  const cur = await store.getDoc('profiles', id);
  if (!cur) throw V.bad('Perfil no encontrado', 404);
  const next = V.cleanProfile(input, cur);
  if (next.name !== cur.name) {
    try { await store.updateUser(me.id, { name: next.name, name_key: V.nameKey(next.name) }); } catch (e) {
      if (e.code === 'DUP') throw V.bad('Ese nombre ya existe', 409);
      throw e;
    }
  }
  await store.putDoc('profiles', id, next);
  // libera el espacio de canciones / fondo que ya no se usan
  const refs = (p) => new Set([...(p.tracks || []).map((t) => t.id), (p.th && p.th.bgimg) || ''].filter(Boolean));
  const still = refs(next);
  for (const old of refs(cur)) {
    if (still.has(old)) continue;
    const a = await store.getAsset(old);
    if (a && a.owner === me.id) await store.deleteAsset(old);
  }
}

async function putGroup(me, id, input) {
  if (!V.isObj(input)) throw V.bad('Grupo inválido');
  const cur = await store.getDoc('groups', id);
  const existing = async (list) => {
    const out = [];
    for (const x of list) if (await userExists(x)) out.push(x);
    return out;
  };
  if (!cur) {
    const mine = (await store.listDocs('groups')).filter((g) => g.data.owner === me.id).length;
    if (mine >= 30) throw V.bad('Ya tienes demasiados grupos');
    const members = (await existing(V.cleanIds(input.members || [], 49).filter((x) => x !== me.id)));
    await store.putDoc('groups', id, {
      name: V.cleanGroupName(input.name), owner: me.id, members: [me.id, ...members], ts: Date.now(),
    });
    return;
  }
  if (!(cur.members || []).includes(me.id)) throw forbidden();
  const next = Object.assign({}, cur);
  if (cur.owner === me.id) {
    if (input.name !== undefined) next.name = V.cleanGroupName(input.name);
    if (input.members !== undefined) next.members = await existing(V.cleanIds(input.members, 50));
    if (input.owner !== undefined && V.isId(input.owner)) next.owner = input.owner;
    if (!next.members.length) throw V.bad('El grupo no puede quedar vacío');
    if (!next.members.includes(next.owner)) next.owner = next.members[0];
  } else {
    // un miembro que no es dueño solo puede salirse
    if (input.members === undefined) throw forbidden();
    const want = V.cleanIds(input.members, 50);
    const expected = cur.members.filter((x) => x !== me.id);
    if (want.length !== expected.length || !want.every((x) => expected.includes(x))) {
      throw forbidden('Solo puedes salir del grupo');
    }
    next.members = expected;
  }
  await store.putDoc('groups', id, next);
}

async function createDoc(me, col, id, input) {
  if (await store.getDoc(col, id)) throw V.bad('Ya existe', 409);
  if (col === 'comments') {
    const d = V.cleanComment(input, me.id);
    const target = await store.getDoc('profiles', d.to);
    if (!target) throw V.bad('Ese perfil no existe', 404);
    if ((target.blocked || []).includes(me.id)) throw forbidden('No puedes comentar en este perfil');
    return store.putDoc(col, id, d);
  }
  if (col === 'blog') {
    const n = (await store.listDocs('blog')).filter((x) => x.data.owner === me.id).length;
    if (n >= 300) throw V.bad('Llegaste al máximo de entradas');
    return store.putDoc(col, id, V.cleanBlog(input, me.id));
  }
  if (col === 'photos') {
    const n = (await store.listDocs('photos')).filter((x) => x.data.owner === me.id).length;
    if (n >= 60) throw V.bad('Máximo 60 fotos por perfil');
    return store.putDoc(col, id, V.cleanPhoto(input, me.id));
  }
  if (col === 'msgs') {
    const d = V.cleanMsg(input, me.id);
    if (d.g) {
      const g = await store.getDoc('groups', d.g);
      if (!g || !(g.members || []).includes(me.id)) throw forbidden('Ya no estás en este grupo');
    } else {
      if (d.to === me.id) throw V.bad('No puedes escribirte a ti');
      const target = await store.getDoc('profiles', d.to);
      if (!target) throw V.bad('Ese usuario no existe', 404);
      if ((target.blocked || []).includes(me.id)) throw forbidden('No puedes enviar mensajes a este usuario');
    }
    return store.putDoc(col, id, d);
  }
  throw V.bad('Colección no válida', 404);
}

async function deleteDoc(me, col, id) {
  const cur = await store.getDoc(col, id);
  if (!cur) return; // ya no existe: éxito silencioso
  if (col === 'comments') {
    if (cur.from !== me.id && cur.to !== me.id) throw forbidden();
  } else if (col === 'photos' || col === 'blog') {
    if (cur.owner !== me.id) throw forbidden();
  } else if (col === 'msgs') {
    if (cur.g) {
      const g = await store.getDoc('groups', cur.g);
      if (g && cur.from !== me.id && g.owner !== me.id) throw forbidden();
    } else if (cur.from !== me.id && cur.to !== me.id) throw forbidden();
  } else if (col === 'groups') {
    if (cur.owner !== me.id) throw forbidden();
    for (const m of await store.listDocs('msgs')) if (m.data.g === id) await store.deleteDoc('msgs', m.id);
  } else if (col === 'profiles') {
    throw forbidden('Para borrar tu perfil usa «Eliminar mi perfil»');
  }
  await store.deleteDoc(col, id);
}

/* Borra TODO lo de una persona cuando elimina su cuenta */
async function purgeUser(id) {
  for (const c of await store.listDocs('comments')) if (c.data.from === id || c.data.to === id) await store.deleteDoc('comments', c.id);
  for (const c of ['photos', 'blog']) for (const d of await store.listDocs(c)) if (d.data.owner === id) await store.deleteDoc(c, d.id);
  for (const m of await store.listDocs('msgs')) if (m.data.from === id || m.data.to === id) await store.deleteDoc('msgs', m.id);
  for (const g of await store.listDocs('groups')) {
    if (!(g.data.members || []).includes(id)) continue;
    const members = g.data.members.filter((x) => x !== id);
    if (!members.length) {
      for (const m of await store.listDocs('msgs')) if (m.data.g === g.id) await store.deleteDoc('msgs', m.id);
      await store.deleteDoc('groups', g.id);
    } else {
      await store.putDoc('groups', g.id, Object.assign({}, g.data, { members, owner: g.data.owner === id ? members[0] : g.data.owner }));
    }
  }
  for (const p of await store.listDocs('profiles')) {
    if (p.id === id) continue;
    const next = Object.assign({}, p.data);
    let changed = false;
    for (const k of ['friends', 'favs', 'blocked']) {
      if ((next[k] || []).includes(id)) { next[k] = next[k].filter((x) => x !== id); changed = true; }
    }
    if (changed) await store.putDoc('profiles', p.id, next);
  }
  for (const a of await store.listAssetIdsByOwner(id)) await store.deleteAsset(a);
  await store.deleteDoc('profiles', id);
  await store.deleteUser(id);
}

/* --------------------------------------------------------------- Rutas */
function sameOriginOrThrow(req) {
  if (req.headers['x-ms'] !== '1') throw forbidden('Petición no válida');
  const o = req.headers.origin;
  if (!o) return;
  let host = '';
  try { host = new URL(o).host; } catch (e) { throw forbidden('Origen no válido'); }
  if (host !== req.headers.host) throw forbidden('Origen no válido');
}

async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;
  const mutating = method === 'POST' || method === 'PUT' || method === 'DELETE';
  if (mutating) sameOriginOrThrow(req);
  const ip = clientIp(req);
  limitOrThrow('api:' + ip, 600, 60000, 'Demasiadas peticiones');

  /* ---- cuenta ---- */
  if (p === '/api/me' && method === 'GET') {
    const u = await currentUser(req);
    return send(res, 200, u ? publicUser(u) : { uid: null });
  }

  if (p === '/api/register' && method === 'POST') {
    if (!REGISTRATION_OPEN) throw forbidden('El registro está cerrado por ahora');
    limitOrThrow('reg:' + ip, 10, 3600000, 'Demasiados registros desde esta conexión. Intenta más tarde.');
    const b = await readJson(req, 300 * 1024);
    const name = V.validName(b.name);
    const pw = V.validPassword(b.password);
    const gender = ['f', 'm', 'o'].includes(b.gender) ? b.gender : 'o';
    const count = (await store.listDocs('profiles')).length;
    if (count >= MAX_USERS) throw forbidden('El sitio llegó al máximo de usuarios');
    const id = 'u' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
    const user = { id, name, name_key: V.nameKey(name), pw: await hashPw(pw) };
    try { await store.createUser(user); } catch (e) {
      if (e.code === 'DUP') throw V.bad('Ese nombre ya existe', 409);
      throw e;
    }
    try {
      const profile = V.cleanProfile(Object.assign({}, V.isObj(b.profile) ? b.profile : {}, { name, gender }), {});
      await store.putDoc('profiles', id, profile);
    } catch (e) {
      await store.deleteUser(id);
      throw e;
    }
    setSession(res, user, !!b.remember);
    return send(res, 200, publicUser(user));
  }

  if (p === '/api/login' && method === 'POST') {
    const b = await readJson(req, 10 * 1024);
    const key = V.nameKey(typeof b.name === 'string' ? b.name : '');
    limitOrThrow('login-ip:' + ip, 40, 900000, 'Demasiados intentos. Espera unos minutos.');
    limitOrThrow('login-name:' + key, 12, 900000, 'Demasiados intentos con este usuario. Espera unos minutos.');
    const u = key ? await store.getUserByKey(key) : null;
    const ok = await checkPw(typeof b.password === 'string' ? b.password.slice(0, 200) : '', u ? u.pw : DUMMY_HASH);
    if (!u || !ok) throw V.bad('Usuario o contraseña incorrectos', 401);
    setSession(res, u, !!b.remember);
    return send(res, 200, publicUser(u));
  }

  if (p === '/api/logout' && method === 'POST') {
    clearSession(res);
    return send(res, 200, { ok: true });
  }

  /* ---- a partir de aquí hace falta sesión ---- */
  const me = await requireUser(req);

  if (p === '/api/password' && method === 'POST') {
    limitOrThrow('pw:' + me.id, 8, 900000);
    const b = await readJson(req, 10 * 1024);
    if (!(await checkPw(typeof b.old === 'string' ? b.old : '', me.pw))) throw V.bad('Contraseña actual incorrecta', 403);
    const hash = await hashPw(V.validPassword(b.new));
    await store.updateUser(me.id, { pw: hash });
    setSession(res, Object.assign({}, me, { pw: hash }), me.remember);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/account/delete' && method === 'POST') {
    limitOrThrow('del:' + me.id, 5, 900000);
    const b = await readJson(req, 10 * 1024);
    if (!(await checkPw(typeof b.password === 'string' ? b.password : '', me.pw))) throw V.bad('Contraseña incorrecta', 403);
    await purgeUser(me.id);
    clearSession(res);
    return send(res, 200, { ok: true });
  }

  /* ---- colecciones (lectura) ---- */
  let m = p.match(/^\/api\/col\/([a-z]+)$/);
  if (m && method === 'GET') {
    const col = m[1];
    if (!COLLECTIONS.includes(col)) throw V.bad('No existe', 404);
    let stamp = (await store.colStamp(col)) + '|' + me.id;
    if (col === 'msgs') stamp += '|' + (await store.colStamp('groups'));
    const etag = '"' + crypto.createHash('sha1').update(stamp).digest('hex').slice(0, 20) + '"';
    if (req.headers['if-none-match'] === etag) { res.writeHead(304, { ETag: etag, 'Cache-Control': 'no-cache' }); return res.end(); }
    const docs = await listFor(col, me.id);
    return send(res, 200, docs, { ETag: etag, 'Cache-Control': 'no-cache' });
  }

  /* ---- documentos (escritura) ---- */
  m = p.match(/^\/api\/doc\/([a-z]+)\/([a-z0-9]+)$/);
  if (m) {
    const col = m[1];
    const id = m[2];
    if (!COLLECTIONS.includes(col) || !V.isId(id)) throw V.bad('No existe', 404);
    limitOrThrow('w:' + me.id, 120, 60000, 'Vas muy rápido. Espera un momento.');
    if (method === 'PUT') {
      const b = await readJson(req, 1.5 * 1024 * 1024);
      if (!V.isObj(b.data)) throw V.bad('Faltan datos');
      if (col === 'profiles') await putProfile(me, id, b.data);
      else if (col === 'groups') await putGroup(me, id, b.data);
      else await createDoc(me, col, id, b.data);
      return send(res, 200, { ok: true });
    }
    if (method === 'DELETE') {
      await deleteDoc(me, col, id);
      return send(res, 200, { ok: true });
    }
  }

  /* ---- archivos (música y fondos) ---- */
  if (p === '/api/assets' && method === 'POST') {
    limitOrThrow('up:' + me.id, 30, 3600000, 'Demasiadas subidas. Intenta más tarde.');
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (!/^audio\/[a-z0-9.+-]+$/.test(type) && !/^image\/(png|jpeg|gif|webp)$/.test(type)) {
      throw V.bad('Solo se permiten audio e imágenes (png, jpg, gif, webp)', 415);
    }
    const data = await readBody(req, MAX_ASSET);
    if (!data.length) throw V.bad('Archivo vacío');
    if ((await store.assetBytesByOwner(me.id)) + data.length > USER_QUOTA) {
      throw V.bad('Llegaste al límite de espacio para tus archivos. Borra alguno primero.', 413);
    }
    const id = crypto.randomBytes(16).toString('hex');
    await store.putAsset({ id, owner: me.id, type, data });
    return send(res, 200, { id, sizeBytes: data.length, contentType: type });
  }

  m = p.match(/^\/api\/assets\/([0-9a-f]{32})$/);
  if (m && method === 'GET') {
    const a = await store.getAsset(m[1]);
    if (!a) return send(res, 404, { error: 'No existe' });
    const total = a.data.length;
    const headers = {
      'Content-Type': a.type,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'private, max-age=86400',
      'Content-Security-Policy': "default-src 'none'; sandbox",
    };
    const r = String(req.headers.range || '').match(/^bytes=(\d*)-(\d*)$/);
    if (r && (r[1] || r[2])) {
      let start = r[1] ? Number(r[1]) : total - Number(r[2]);
      let end = r[1] && r[2] ? Number(r[2]) : total - 1;
      start = Math.max(0, start);
      end = Math.min(end, total - 1);
      if (start > end || start >= total) {
        res.writeHead(416, { 'Content-Range': 'bytes */' + total });
        return res.end();
      }
      headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + total;
      return send(res, 206, a.data.subarray(start, end + 1), headers);
    }
    return send(res, 200, a.data, headers);
  }
  if (m && method === 'DELETE') {
    const a = await store.getAsset(m[1]);
    if (a && a.owner !== me.id) throw forbidden();
    if (a) await store.deleteAsset(m[1]);
    return send(res, 200, { ok: true });
  }

  throw V.bad('No existe', 404);
}

async function handle(req, res) {
  securityHeaders(res);
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/healthz') return send(res, 200, { ok: true });
  if (url.pathname.startsWith('/api/')) return handleApi(req, res, url);
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Método no permitido' });
  if (url.pathname === '/' || url.pathname === '/index.html') {
    if (!indexCache || !PROD) indexCache = fs.readFileSync(INDEX);
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': indexCache.length,
      'Cache-Control': 'no-cache',
      'Content-Security-Policy': PAGE_CSP,
    });
    return res.end(req.method === 'HEAD' ? undefined : indexCache);
  }
  if (url.pathname === '/favicon.ico') { res.writeHead(204); return res.end(); }
  return send(res, 404, { error: 'No existe' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    if (res.headersSent) { res.end(); return; }
    if (e && e.status) return send(res, e.status, { error: e.message });
    console.error(e);
    return send(res, 500, { error: 'Error interno del servidor' });
  });
});
server.keepAliveTimeout = 65000;

async function start(port = PORT) {
  await store.init();
  await new Promise((ok) => server.listen(port, ok));
  console.log('MySpace en línea escuchando en el puerto ' + server.address().port + ' (almacenamiento: ' + store.kind + ')');
  return server;
}
function stop() { return new Promise((ok) => server.close(async () => { await store.close(); ok(); })); }

if (require.main === module) {
  start().catch((e) => { console.error(e); process.exit(1); });
  const bye = () => stop().then(() => process.exit(0));
  process.on('SIGTERM', bye);
  process.on('SIGINT', bye);
}
module.exports = { start, stop };

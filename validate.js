'use strict';
/*
 * Todo lo que llega del navegador se trata como NO confiable.
 * Aquí se limpia y se limita antes de guardarlo, para que nadie pueda
 * inyectar código (XSS), suplantar a otro usuario o llenar la base de datos.
 */

const ID_RE = /^[a-z0-9]{3,32}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEXCOL = /^#[0-9a-fA-F]{6}$/;
const DATA_IMG = /^data:image\/(?:png|jpe?g|gif|webp);base64,[A-Za-z0-9+/]+={0,2}$/;
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u2028\u2029]/g;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function bad(message, status = 400) {
  const e = new Error(message);
  e.status = status;
  return e;
}
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isId = (v) => typeof v === 'string' && ID_RE.test(v);

function text(v, max) {
  if (typeof v !== 'string') throw bad('Dato de texto inválido');
  return v.replace(CONTROL, '').slice(0, max);
}
function line(v, max) { // una sola línea
  return text(v, max * 2).replace(/\s+/g, ' ').trim().slice(0, max);
}

/* Clave de inicio de sesión: sin importar mayúsculas ni espacios extra */
function nameKey(name) {
  return String(name).normalize('NFKC').replace(/\s+/g, ' ').trim().toLowerCase();
}
function validName(v) {
  const n = line(typeof v === 'string' ? v : '', 24);
  if (n.length < 2) throw bad('El nombre necesita mínimo 2 caracteres');
  return n;
}
function validPassword(v) {
  if (typeof v !== 'string' || v.length < 6) throw bad('La contraseña necesita mínimo 6 caracteres');
  if (v.length > 200) throw bad('La contraseña es demasiado larga');
  return v;
}

function dataImage(v, maxLen) {
  if (v === '' || v == null) return '';
  if (typeof v !== 'string' || v.length > maxLen || !DATA_IMG.test(v)) throw bad('Imagen no válida');
  return v;
}

/* CSS personalizado del perfil. Se queda dentro de #main { ... } */
function cleanCss(v) {
  let c = text(v, 6000).replace(/\/\*[\s\S]*?\*\//g, '');
  const banned = /@import|@charset|@namespace|@font-face|expression\s*\(|javascript:|vbscript:|behaviou?r\s*:|-moz-binding|position\s*:\s*(?:fixed|sticky)|\\|url\s*\((?!\s*['"]?data:image\/(?:png|jpe?g|gif|webp);base64,)/i;
  if (banned.test(c)) return null;
  let depth = 0;
  for (const ch of c) {
    if (ch === '{') depth++;
    else if (ch === '}') { depth--; if (depth < 0) return null; }
  }
  if (depth !== 0) return null;
  return c;
}

function cleanSec(v) {
  const out = {};
  if (!isObj(v)) return out;
  for (const k of ['blurbs', 'about', 'meet', 'ct', 'int', 'det', 'fr', 'ph', 'cm']) {
    if (!isObj(v[k])) continue;
    const o = {};
    for (const f of ['h', 'b', 'x']) if (typeof v[k][f] === 'string' && HEXCOL.test(v[k][f])) o[f] = v[k][f];
    out[k] = o;
  }
  return out;
}

function cleanTheme(v) {
  if (!isObj(v)) throw bad('Tema inválido');
  const out = {};
  let n = 0;
  for (const [k, val] of Object.entries(v)) {
    if (++n > 150) break;
    if (!/^[A-Za-z0-9]{1,12}$/.test(k) || FORBIDDEN_KEYS.has(k)) continue;
    if (k === 'sec') { out.sec = cleanSec(val); continue; }
    if (k === 'bgimg') { out.bgimg = typeof val === 'string' && HEX32.test(val) ? val : ''; continue; }
    const s = typeof val === 'number' ? String(val) : val;
    if (typeof s !== 'string' || s.length > 60 || !/^[\w#.,%() \-]*$/.test(s)) continue;
    out[k] = s;
  }
  return out;
}

function cleanKv(v, maxKeys, kmax, vmax) {
  if (!isObj(v)) throw bad('Datos inválidos');
  const out = {};
  let n = 0;
  for (const [k, val] of Object.entries(v)) {
    if (n >= maxKeys) break;
    if (FORBIDDEN_KEYS.has(k) || typeof val !== 'string') continue;
    const key = line(k, kmax);
    if (!key) continue;
    out[key] = line(val, vmax) || '—';
    n++;
  }
  return out;
}

function cleanIds(v, max) {
  if (!Array.isArray(v)) throw bad('Lista inválida');
  return [...new Set(v.filter(isId))].slice(0, max);
}

function cleanPairs(v, max) {
  if (!Array.isArray(v)) throw bad('Lista inválida');
  const out = [];
  for (const x of v) {
    if (!isObj(x) || typeof x.a !== 'string') continue;
    const a = line(x.a, 80);
    if (!a) continue;
    out.push({ a, b: typeof x.b === 'string' ? line(x.b, 80) : '' });
    if (out.length >= max) break;
  }
  return out;
}

function cleanTracks(v) {
  if (!Array.isArray(v)) throw bad('Lista inválida');
  const out = [];
  for (const x of v) {
    if (!isObj(x) || typeof x.id !== 'string' || !HEX32.test(x.id)) continue;
    out.push({ id: x.id, t: line(typeof x.t === 'string' ? x.t : 'Canción', 100) || 'Canción' });
    if (out.length >= 8) break;
  }
  return out;
}

/*
 * Aplica los cambios `input` sobre el perfil `base`.
 * Campos desconocidos se ignoran. Devuelve el perfil limpio.
 * Si el CSS no es seguro se conserva el anterior (no se guarda el nuevo).
 */
function cleanProfile(input, base) {
  if (!isObj(input)) throw bad('Perfil inválido');
  const out = { ...base };
  for (const [k, v] of Object.entries(input)) {
    switch (k) {
      case 'name': out.name = validName(v); break;
      case 'status': out.status = line(v, 120); break;
      case 'mood': out.mood = line(v, 40); break;
      case 'song': out.song = line(v, 120); break;
      case 'quote': out.quote = text(v, 300); break;
      case 'mq': out.mq = line(v, 200); break;
      case 'about': out.about = text(v, 3000); break;
      case 'meet': out.meet = text(v, 1500); break;
      case 'stick': out.stick = line(v, 16); break;
      case 'gender': if (['f', 'm', 'o'].includes(v)) out.gender = v; break;
      case 'photo': out.photo = dataImage(v, 300000); break;
      case 'css': { const c = cleanCss(v); if (c !== null) out.css = c; break; }
      case 'd': out.d = cleanKv(v, 30, 40, 200); break;
      case 'int': out.int = cleanKv(v, 30, 40, 400); break;
      case 'friends': out.friends = cleanIds(v, 100); break;
      case 'favs': out.favs = cleanIds(v, 200); break;
      case 'blocked': out.blocked = cleanIds(v, 300); break;
      case 'movies': out.movies = cleanPairs(v, 60); break;
      case 'music': out.music = cleanPairs(v, 60); break;
      case 'tracks': out.tracks = cleanTracks(v); break;
      case 'th': out.th = cleanTheme(v); break;
      default: break; // ignorado
    }
  }
  return out;
}

/* ---- documentos nuevos (el servidor pone from/owner/ts, nunca el navegador) ---- */
function cleanComment(input, me) {
  if (!isObj(input) || !isId(input.to)) throw bad('Comentario inválido');
  const t = text(typeof input.text === 'string' ? input.text : '', 1000).trim();
  if (!t) throw bad('Escribe algo');
  return { to: input.to, from: me, text: t, ts: Date.now() };
}
function cleanBlog(input, me) {
  if (!isObj(input)) throw bad('Entrada inválida');
  const title = line(typeof input.title === 'string' ? input.title : '', 80);
  const t = text(typeof input.text === 'string' ? input.text : '', 8000).trim();
  if (!title || !t) throw bad('Falta título o texto');
  return { owner: me, title, text: t, ts: Date.now() };
}
function cleanPhoto(input, me) {
  if (!isObj(input)) throw bad('Foto inválida');
  const data = dataImage(input.data, 900000);
  if (!data) throw bad('Foto inválida');
  return { owner: me, data, cap: line(typeof input.cap === 'string' ? input.cap : '', 80), ts: Date.now() };
}
function cleanMsg(input, me) {
  if (!isObj(input)) throw bad('Mensaje inválido');
  const t = text(typeof input.text === 'string' ? input.text : '', 2000).trim();
  if (!t) throw bad('Escribe un mensaje');
  const out = { from: me, text: t, ts: Date.now() };
  if (input.g !== undefined && input.g !== null && input.g !== '') {
    if (!isId(input.g)) throw bad('Grupo inválido');
    out.g = input.g;
  } else {
    if (!isId(input.to)) throw bad('Destinatario inválido');
    out.to = input.to;
  }
  return out;
}
function cleanGroupName(v) {
  const n = line(typeof v === 'string' ? v : '', 40);
  if (!n) throw bad('Ponle un nombre al grupo');
  return n;
}

module.exports = {
  bad, isObj, isId, ID_RE, HEX32, nameKey, validName, validPassword, line, text,
  cleanProfile, cleanComment, cleanBlog, cleanPhoto, cleanMsg, cleanGroupName, cleanIds,
};

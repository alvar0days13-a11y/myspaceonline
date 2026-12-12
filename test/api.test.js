'use strict';
process.env.MEMORY_PERSIST = '0';
process.env.SESSION_SECRET = 'secreto-de-prueba-0123456789';
delete process.env.DATABASE_URL;
const assert = require('assert');
const { start, stop } = require('../server');

let base = '';
let passed = 0;
async function call(method, path, body, jar, extra = {}) {
  const headers = Object.assign({ 'x-ms': '1' }, extra);
  if (jar && jar.c) headers.cookie = jar.c;
  let payload;
  if (body instanceof Buffer) payload = body;
  else if (body !== undefined) { headers['content-type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(base + path, { method, headers, body: payload });
  const sc = r.headers.get('set-cookie');
  if (sc && jar) jar.c = sc.split(';')[0].startsWith('ms_sid=;') ? '' : sc.split(';')[0];
  let data = null;
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('json')) data = await r.json();
  else data = Buffer.from(await r.arrayBuffer());
  return { status: r.status, data, headers: r.headers };
}
async function test(name, fn) {
  try { await fn(); passed++; console.log('  ✔ ' + name); } catch (e) { console.error('  ✘ ' + name + '\n    ' + e.message); process.exitCode = 1; }
}
const ids = (r) => r.data.map((d) => d.id);
const jpg = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP';

(async () => {
  const srv = await start(0);
  base = 'http://127.0.0.1:' + srv.address().port;
  const A = {}; const B = {}; const C = {}; const anon = {};
  let a; let b; let c;

  console.log('Cuentas');
  await test('registrar usuarias A, B y C', async () => {
    const ra = await call('POST', '/api/register', { name: 'Ana', password: 'clave-ana', gender: 'f' }, A);
    const rb = await call('POST', '/api/register', { name: 'Beto', password: 'clave-beto', gender: 'm' }, B);
    const rc = await call('POST', '/api/register', { name: 'Caro', password: 'clave-caro', gender: 'o' }, C);
    assert.strictEqual(ra.status, 200); assert.strictEqual(rb.status, 200); assert.strictEqual(rc.status, 200);
    a = ra.data.uid; b = rb.data.uid; c = rc.data.uid;
  });
  await test('nombre repetido (sin importar mayúsculas) -> 409', async () => {
    const r = await call('POST', '/api/register', { name: ' ANA ', password: 'otra-clave' }, anon);
    assert.strictEqual(r.status, 409);
  });
  await test('contraseña corta -> 400', async () => {
    const r = await call('POST', '/api/register', { name: 'Nuevo', password: '123' }, anon);
    assert.strictEqual(r.status, 400);
  });
  await test('/api/me devuelve la sesión', async () => {
    assert.strictEqual((await call('GET', '/api/me', undefined, A)).data.uid, a);
    assert.strictEqual((await call('GET', '/api/me', undefined, anon)).data.uid, null);
  });
  await test('login correcto e incorrecto', async () => {
    const J = {};
    assert.strictEqual((await call('POST', '/api/login', { name: 'beto', password: 'mal' }, J)).status, 401);
    assert.strictEqual((await call('POST', '/api/login', { name: 'beto', password: 'clave-beto' }, J)).status, 200);
    assert.strictEqual((await call('GET', '/api/me', undefined, J)).data.uid, b);
  });

  console.log('Seguridad básica');
  await test('sin sesión no se leen datos', async () => {
    assert.strictEqual((await call('GET', '/api/col/profiles', undefined, anon)).status, 401);
  });
  await test('sin cabecera anti-CSRF se rechaza', async () => {
    const r = await fetch(base + '/api/logout', { method: 'POST' });
    assert.strictEqual(r.status, 403);
  });
  await test('origen distinto se rechaza', async () => {
    const r = await call('POST', '/api/logout', {}, A, { origin: 'https://sitio-malo.example' });
    assert.strictEqual(r.status, 403);
  });
  await test('no existe ninguna ruta de administradora', async () => {
    for (const p of ['/api/admin', '/api/col/adm', '/api/col/auth', '/api/col/users']) {
      const r = await call('GET', p, undefined, A);
      assert.ok(r.status === 404, p + ' -> ' + r.status);
    }
  });
  await test('cabeceras de seguridad en la página', async () => {
    const r = await fetch(base + '/');
    assert.ok(r.headers.get('content-security-policy').includes("frame-ancestors 'none'"));
    assert.strictEqual(r.headers.get('x-content-type-options'), 'nosniff');
  });

  console.log('Perfiles');
  await test('cada quien edita solo su perfil', async () => {
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${a}`, { data: { status: 'Hola mundo' } }, A)).status, 200);
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${b}`, { data: { status: 'hackeado' } }, A)).status, 403);
    const r = await call('GET', '/api/col/profiles', undefined, B);
    assert.strictEqual(r.data.find((d) => d.id === a).data.status, 'Hola mundo');
  });
  await test('no se puede borrar un perfil con la API de documentos', async () => {
    assert.strictEqual((await call('DELETE', `/api/doc/profiles/${a}`, undefined, A)).status, 403);
  });
  await test('foto con inyección se rechaza; foto válida se acepta', async () => {
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${a}`, { data: { photo: 'x");} body{display:none' } }, A)).status, 400);
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${a}`, { data: { photo: jpg } }, A)).status, 200);
  });
  await test('CSS peligroso no se guarda; CSS normal sí', async () => {
    await call('PUT', `/api/doc/profiles/${a}`, { data: { css: '.box{border:2px dashed hotpink}' } }, A);
    for (const bad of ['} body{display:none} #x{', '.a{position:fixed;top:0}', '@import url(//x.y/z.css);', '.a{background:url(https://x.y/i.png)}']) {
      await call('PUT', `/api/doc/profiles/${a}`, { data: { css: bad } }, A);
    }
    const r = await call('GET', '/api/col/profiles', undefined, A);
    assert.strictEqual(r.data.find((d) => d.id === a).data.css, '.box{border:2px dashed hotpink}');
  });
  await test('tema: valores raros se descartan', async () => {
    await call('PUT', `/api/doc/profiles/${a}`, { data: { th: { bg: '#112233', font: 'Arial;}body{x:1', ink: '#fff', bgimg: 'no-es-hex', sec: { about: { h: '#aabbcc', b: 'red;' } } } } }, A);
    const th = (await call('GET', '/api/col/profiles', undefined, A)).data.find((d) => d.id === a).data.th;
    assert.strictEqual(th.bg, '#112233'); assert.strictEqual(th.font, undefined); assert.strictEqual(th.bgimg, '');
    assert.deepStrictEqual(th.sec.about, { h: '#aabbcc' });
  });
  await test('cambiar nombre: no puede chocar con otro', async () => {
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${a}`, { data: { name: 'beto' } }, A)).status, 409);
    assert.strictEqual((await call('PUT', `/api/doc/profiles/${a}`, { data: { name: 'Ana María' } }, A)).status, 200);
    assert.strictEqual((await call('POST', '/api/login', { name: 'ana maría', password: 'clave-ana' }, {})).status, 200);
  });

  console.log('Mensajes privados');
  await test('un mensaje solo lo ven quien lo envía y quien lo recibe', async () => {
    assert.strictEqual((await call('PUT', '/api/doc/msgs/m1abc', { data: { to: b, text: 'secreto', from: c, ts: 1 } }, A)).status, 200);
    const ra = await call('GET', '/api/col/msgs', undefined, A);
    const rb = await call('GET', '/api/col/msgs', undefined, B);
    const rc = await call('GET', '/api/col/msgs', undefined, C);
    assert.deepStrictEqual(ids(ra), ['m1abc']); assert.deepStrictEqual(ids(rb), ['m1abc']); assert.deepStrictEqual(ids(rc), []);
    assert.strictEqual(ra.data[0].data.from, a, 'el servidor pone el remitente real');
    assert.ok(ra.data[0].data.ts > 1000, 'el servidor pone la hora');
  });
  await test('C no puede borrar ni leer mensajes ajenos', async () => {
    assert.strictEqual((await call('DELETE', '/api/doc/msgs/m1abc', undefined, C)).status, 403);
  });
  await test('bloqueo: la lista de bloqueados no se filtra, pero el bloqueo funciona', async () => {
    await call('PUT', `/api/doc/profiles/${b}`, { data: { blocked: [a, c] } }, B);
    const viewA = (await call('GET', '/api/col/profiles', undefined, A)).data.find((d) => d.id === b).data.blocked;
    assert.deepStrictEqual(viewA, [a], 'A solo ve que B la bloqueó a ella');
    const viewB = (await call('GET', '/api/col/profiles', undefined, B)).data.find((d) => d.id === b).data.blocked;
    assert.deepStrictEqual(viewB.sort(), [a, c].sort());
    assert.strictEqual((await call('PUT', '/api/doc/msgs/m2abc', { data: { to: b, text: 'hola' } }, A)).status, 403);
    assert.strictEqual((await call('PUT', '/api/doc/comments/c9abc', { data: { to: b, text: 'hola' } }, A)).status, 403);
    await call('PUT', `/api/doc/profiles/${b}`, { data: { blocked: [] } }, B);
  });

  console.log('Comentarios, fotos y blog');
  await test('comentar, y solo borra quien escribió o quien recibió', async () => {
    assert.strictEqual((await call('PUT', '/api/doc/comments/c1abc', { data: { to: b, text: '<b>hola</b>', from: c } }, A)).status, 200);
    const list = (await call('GET', '/api/col/comments', undefined, C)).data;
    assert.strictEqual(list[0].data.from, a);
    assert.strictEqual((await call('DELETE', '/api/doc/comments/c1abc', undefined, C)).status, 403);
    assert.strictEqual((await call('DELETE', '/api/doc/comments/c1abc', undefined, B)).status, 200);
  });
  await test('fotos y blog: solo el dueño borra; no se pisa lo de otro', async () => {
    assert.strictEqual((await call('PUT', '/api/doc/photos/p1abc', { data: { data: jpg, cap: 'mi foto' } }, A)).status, 200);
    assert.strictEqual((await call('PUT', '/api/doc/photos/p1abc', { data: { data: jpg } }, B)).status, 409);
    assert.strictEqual((await call('DELETE', '/api/doc/photos/p1abc', undefined, B)).status, 403);
    assert.strictEqual((await call('PUT', '/api/doc/blog/b1abc', { data: { title: 'T', text: 'Texto' } }, A)).status, 200);
    assert.strictEqual((await call('DELETE', '/api/doc/blog/b1abc', undefined, A)).status, 200);
    assert.strictEqual((await call('PUT', '/api/doc/photos/p2abc', { data: { data: 'javascript:alert(1)' } }, A)).status, 400);
  });

  console.log('Grupos');
  await test('grupo privado: solo lo ven sus miembros', async () => {
    assert.strictEqual((await call('PUT', '/api/doc/groups/g1abc', { data: { name: 'Mi grupo', members: [b] } }, A)).status, 200);
    assert.strictEqual((await call('PUT', '/api/doc/msgs/m3abc', { data: { g: 'g1abc', text: 'hola grupo' } }, A)).status, 200);
    assert.deepStrictEqual(ids(await call('GET', '/api/col/groups', undefined, B)), ['g1abc']);
    assert.deepStrictEqual(ids(await call('GET', '/api/col/groups', undefined, C)), []);
    assert.ok(ids(await call('GET', '/api/col/msgs', undefined, B)).includes('m3abc'));
    assert.ok(!ids(await call('GET', '/api/col/msgs', undefined, C)).includes('m3abc'));
    assert.strictEqual((await call('PUT', '/api/doc/msgs/m4abc', { data: { g: 'g1abc', text: 'intruso' } }, C)).status, 403);
  });
  await test('solo la dueña administra; un miembro solo puede salir', async () => {
    assert.strictEqual((await call('PUT', '/api/doc/groups/g1abc', { data: { members: [a, b, c] } }, B)).status, 403);
    assert.strictEqual((await call('PUT', '/api/doc/groups/g1abc', { data: { members: [a, b, c] } }, A)).status, 200);
    assert.strictEqual((await call('PUT', '/api/doc/groups/g1abc', { data: { members: [a, b] } }, C)).status, 200);
    assert.deepStrictEqual(ids(await call('GET', '/api/col/groups', undefined, C)), []);
    assert.ok(!ids(await call('GET', '/api/col/msgs', undefined, C)).includes('m3abc'));
  });
  await test('al borrar el grupo se borran sus mensajes', async () => {
    assert.strictEqual((await call('DELETE', '/api/doc/groups/g1abc', undefined, B)).status, 403);
    assert.strictEqual((await call('DELETE', '/api/doc/groups/g1abc', undefined, A)).status, 200);
    assert.ok(!ids(await call('GET', '/api/col/msgs', undefined, A)).includes('m3abc'));
  });

  console.log('Archivos (música y fondos)');
  let assetId = '';
  await test('subir, leer con Range, y solo el dueño borra', async () => {
    const buf = Buffer.from('0123456789abcdefghij');
    const up = await call('POST', '/api/assets', buf, A, { 'content-type': 'audio/mpeg' });
    assert.strictEqual(up.status, 200); assetId = up.data.id;
    const full = await call('GET', '/api/assets/' + assetId, undefined, B);
    assert.strictEqual(full.status, 200); assert.strictEqual(full.data.toString(), buf.toString());
    const part = await call('GET', '/api/assets/' + assetId, undefined, B, { range: 'bytes=2-5' });
    assert.strictEqual(part.status, 206); assert.strictEqual(part.data.toString(), '2345');
    assert.strictEqual((await call('GET', '/api/assets/' + assetId, undefined, anon)).status, 401);
    assert.strictEqual((await call('DELETE', '/api/assets/' + assetId, undefined, B)).status, 403);
  });
  await test('tipos peligrosos (html, svg) no se aceptan', async () => {
    for (const t of ['text/html', 'image/svg+xml', 'application/javascript']) {
      assert.strictEqual((await call('POST', '/api/assets', Buffer.from('<script>x</script>'), A, { 'content-type': t })).status, 415);
    }
  });

  console.log('Sondeo eficiente');
  await test('ETag: sin cambios responde 304', async () => {
    const r1 = await call('GET', '/api/col/profiles', undefined, A);
    const et = r1.headers.get('etag');
    const r2 = await fetch(base + '/api/col/profiles', { headers: { cookie: A.c, 'if-none-match': et } });
    assert.strictEqual(r2.status, 304);
    await call('PUT', `/api/doc/profiles/${a}`, { data: { mood: 'otro' } }, A);
    const r3 = await fetch(base + '/api/col/profiles', { headers: { cookie: A.c, 'if-none-match': et } });
    assert.strictEqual(r3.status, 200);
  });

  console.log('Contraseña y cuenta');
  await test('cambiar contraseña cierra las sesiones viejas', async () => {
    const old = { c: B.c };
    assert.strictEqual((await call('POST', '/api/password', { old: 'mal', new: 'nueva-clave' }, B)).status, 403);
    assert.strictEqual((await call('POST', '/api/password', { old: 'clave-beto', new: 'nueva-clave' }, B)).status, 200);
    assert.strictEqual((await call('GET', '/api/me', undefined, old)).data.uid, null, 'la sesión vieja ya no sirve');
    assert.strictEqual((await call('GET', '/api/me', undefined, B)).data.uid, b);
  });
  await test('eliminar cuenta borra todo rastro', async () => {
    await call('PUT', `/api/doc/profiles/${c}`, { data: { friends: [a], favs: [a] } }, C);
    await call('PUT', `/api/doc/profiles/${a}`, { data: { friends: [c], favs: [c] } }, A);
    await call('PUT', '/api/doc/comments/c5abc', { data: { to: a, text: 'adiós' } }, C);
    await call('PUT', '/api/doc/msgs/m5abc', { data: { to: a, text: 'chao' } }, C);
    assert.strictEqual((await call('POST', '/api/account/delete', { password: 'mal' }, C)).status, 403);
    assert.strictEqual((await call('POST', '/api/account/delete', { password: 'clave-caro' }, C)).status, 200);
    assert.strictEqual((await call('GET', '/api/me', undefined, C)).data.uid, null);
    const profs = (await call('GET', '/api/col/profiles', undefined, A)).data;
    assert.ok(!profs.some((p) => p.id === c));
    assert.deepStrictEqual(profs.find((p) => p.id === a).data.friends, []);
    assert.ok(!ids(await call('GET', '/api/col/comments', undefined, A)).includes('c5abc'));
    assert.ok(!ids(await call('GET', '/api/col/msgs', undefined, A)).includes('m5abc'));
    assert.strictEqual((await call('POST', '/api/login', { name: 'caro', password: 'clave-caro' }, {})).status, 401);
  });
  await test('límite de intentos de contraseña (fuerza bruta)', async () => {
    let last = 0;
    for (let i = 0; i < 14; i++) last = (await call('POST', '/api/login', { name: 'beto', password: 'x' + i }, {})).status;
    assert.strictEqual(last, 429);
  });

  console.log('\n' + passed + ' pruebas correctas' + (process.exitCode ? ' (con fallos)' : ''));
  await stop();
})().catch((e) => { console.error(e); process.exit(1); });

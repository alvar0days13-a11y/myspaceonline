'use strict';
/*
 * Capa de almacenamiento.
 *  - Con DATABASE_URL  -> PostgreSQL (producción, Render).
 *  - Sin DATABASE_URL  -> memoria + archivo JSON en ./data (solo para probar en tu computador).
 * Ambas implementan exactamente la misma interfaz asíncrona.
 */
const fs = require('fs');
const path = require('path');

/* ---------------------------------------------------------------- Memoria */
function memoryStore() {
  const dir = process.env.DATA_DIR || path.join(__dirname, 'data');
  const file = path.join(dir, 'dev-data.json');
  const persist = process.env.MEMORY_PERSIST !== '0';
  let st = { rev: 0, users: {}, docs: {}, assets: {} };
  const blobs = new Map();
  let timer = null;

  const save = () => {
    if (!persist) return;
    clearTimeout(timer);
    timer = setTimeout(() => {
      try {
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(file, JSON.stringify(st));
      } catch (e) { console.error('No se pudo guardar data/dev-data.json:', e.message); }
    }, 200);
  };
  const blobPath = (id) => path.join(dir, 'assets', id);

  return {
    kind: 'memoria',
    async init() {
      if (!persist) return;
      try {
        st = Object.assign(st, JSON.parse(fs.readFileSync(file, 'utf8')));
      } catch (e) { /* primera vez */ }
    },
    /* usuarios */
    async getUserById(id) { return st.users[id] ? { ...st.users[id] } : null; },
    async getUserByKey(key) {
      const u = Object.values(st.users).find((x) => x.name_key === key);
      return u ? { ...u } : null;
    },
    async createUser(u) {
      if (Object.values(st.users).some((x) => x.name_key === u.name_key)) {
        const e = new Error('DUP'); e.code = 'DUP'; throw e;
      }
      st.users[u.id] = { ...u };
      save();
    },
    async updateUser(id, patch) {
      const u = st.users[id];
      if (!u) return;
      if (patch.name_key && Object.values(st.users).some((x) => x.id !== id && x.name_key === patch.name_key)) {
        const e = new Error('DUP'); e.code = 'DUP'; throw e;
      }
      Object.assign(u, patch);
      save();
    },
    async deleteUser(id) { delete st.users[id]; save(); },
    /* documentos */
    async listDocs(col) {
      const c = st.docs[col] || {};
      return Object.keys(c).map((id) => ({ id, data: JSON.parse(JSON.stringify(c[id].data)) }));
    },
    async getDoc(col, id) {
      const d = (st.docs[col] || {})[id];
      return d ? JSON.parse(JSON.stringify(d.data)) : null;
    },
    async putDoc(col, id, data) {
      (st.docs[col] = st.docs[col] || {})[id] = { data: JSON.parse(JSON.stringify(data)), rev: ++st.rev };
      save();
    },
    async deleteDoc(col, id) {
      if (st.docs[col]) delete st.docs[col][id];
      save();
    },
    async colStamp(col) {
      const c = st.docs[col] || {};
      const ids = Object.keys(c);
      let max = 0;
      ids.forEach((i) => { if (c[i].rev > max) max = c[i].rev; });
      return ids.length + '-' + max;
    },
    /* archivos (música, fondos) */
    async putAsset(a) {
      st.assets[a.id] = { id: a.id, owner: a.owner, type: a.type, size: a.data.length };
      blobs.set(a.id, a.data);
      if (persist) {
        try {
          fs.mkdirSync(path.join(dir, 'assets'), { recursive: true });
          fs.writeFileSync(blobPath(a.id), a.data);
        } catch (e) { /* ignorar */ }
      }
      save();
    },
    async getAsset(id) {
      const m = st.assets[id];
      if (!m) return null;
      let data = blobs.get(id);
      if (!data) {
        try { data = fs.readFileSync(blobPath(id)); blobs.set(id, data); } catch (e) { return null; }
      }
      return { ...m, data };
    },
    async deleteAsset(id) {
      delete st.assets[id];
      blobs.delete(id);
      try { fs.unlinkSync(blobPath(id)); } catch (e) { /* ignorar */ }
      save();
    },
    async assetBytesByOwner(owner) {
      return Object.values(st.assets).filter((a) => a.owner === owner).reduce((s, a) => s + a.size, 0);
    },
    async listAssetIdsByOwner(owner) {
      return Object.values(st.assets).filter((a) => a.owner === owner).map((a) => a.id);
    },
    async close() { clearTimeout(timer); },
  };
}

/* -------------------------------------------------------------- PostgreSQL */
function pgStore(url) {
  const { Pool } = require('pg');
  const local = /(localhost|127\.0\.0\.1)/.test(url);
  const ssl = process.env.PGSSLMODE === 'disable' || local ? false : { rejectUnauthorized: false };
  const pool = new Pool({ connectionString: url, ssl, max: 8 });
  const q = (text, params) => pool.query(text, params);
  const dup = (e) => {
    if (e && e.code === '23505') { const x = new Error('DUP'); x.code = 'DUP'; throw x; }
    throw e;
  };

  return {
    kind: 'postgresql',
    async init() {
      await q(`CREATE TABLE IF NOT EXISTS users (
        id text PRIMARY KEY,
        name text NOT NULL,
        name_key text NOT NULL UNIQUE,
        pw text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
      )`);
      await q('CREATE SEQUENCE IF NOT EXISTS docs_rev_seq');
      await q(`CREATE TABLE IF NOT EXISTS docs (
        col text NOT NULL,
        id text NOT NULL,
        data jsonb NOT NULL,
        rev bigint NOT NULL,
        PRIMARY KEY (col, id)
      )`);
      await q(`CREATE TABLE IF NOT EXISTS assets (
        id text PRIMARY KEY,
        owner text NOT NULL,
        type text NOT NULL,
        size integer NOT NULL,
        data bytea NOT NULL
      )`);
      await q('CREATE INDEX IF NOT EXISTS assets_owner_idx ON assets (owner)');
    },
    async getUserById(id) {
      const r = await q('SELECT id, name, name_key, pw FROM users WHERE id = $1', [id]);
      return r.rows[0] || null;
    },
    async getUserByKey(key) {
      const r = await q('SELECT id, name, name_key, pw FROM users WHERE name_key = $1', [key]);
      return r.rows[0] || null;
    },
    async createUser(u) {
      try {
        await q('INSERT INTO users (id, name, name_key, pw) VALUES ($1, $2, $3, $4)', [u.id, u.name, u.name_key, u.pw]);
      } catch (e) { dup(e); }
    },
    async updateUser(id, patch) {
      try {
        if (patch.name !== undefined) {
          await q('UPDATE users SET name = $2, name_key = $3 WHERE id = $1', [id, patch.name, patch.name_key]);
        }
        if (patch.pw !== undefined) {
          await q('UPDATE users SET pw = $2 WHERE id = $1', [id, patch.pw]);
        }
      } catch (e) { dup(e); }
    },
    async deleteUser(id) { await q('DELETE FROM users WHERE id = $1', [id]); },

    async listDocs(col) {
      const r = await q('SELECT id, data FROM docs WHERE col = $1', [col]);
      return r.rows.map((x) => ({ id: x.id, data: x.data }));
    },
    async getDoc(col, id) {
      const r = await q('SELECT data FROM docs WHERE col = $1 AND id = $2', [col, id]);
      return r.rows[0] ? r.rows[0].data : null;
    },
    async putDoc(col, id, data) {
      await q(
        `INSERT INTO docs (col, id, data, rev) VALUES ($1, $2, $3::jsonb, nextval('docs_rev_seq'))
         ON CONFLICT (col, id) DO UPDATE SET data = EXCLUDED.data, rev = EXCLUDED.rev`,
        [col, id, JSON.stringify(data)]
      );
    },
    async deleteDoc(col, id) { await q('DELETE FROM docs WHERE col = $1 AND id = $2', [col, id]); },
    async colStamp(col) {
      const r = await q('SELECT count(*)::int AS n, COALESCE(max(rev), 0)::text AS m FROM docs WHERE col = $1', [col]);
      return r.rows[0].n + '-' + r.rows[0].m;
    },

    async putAsset(a) {
      await q('INSERT INTO assets (id, owner, type, size, data) VALUES ($1, $2, $3, $4, $5)',
        [a.id, a.owner, a.type, a.data.length, a.data]);
    },
    async getAsset(id) {
      const r = await q('SELECT id, owner, type, data FROM assets WHERE id = $1', [id]);
      return r.rows[0] || null;
    },
    async deleteAsset(id) { await q('DELETE FROM assets WHERE id = $1', [id]); },
    async assetBytesByOwner(owner) {
      const r = await q('SELECT COALESCE(sum(size), 0)::int AS s FROM assets WHERE owner = $1', [owner]);
      return r.rows[0].s;
    },
    async listAssetIdsByOwner(owner) {
      const r = await q('SELECT id FROM assets WHERE owner = $1', [owner]);
      return r.rows.map((x) => x.id);
    },
    async close() { await pool.end(); },
  };
}

function createStore() {
  const url = process.env.DATABASE_URL;
  if (url) return pgStore(url);
  if (process.env.NODE_ENV === 'production' && process.env.ALLOW_MEMORY_STORE !== '1') {
    console.error('ERROR: en producción necesitas DATABASE_URL (PostgreSQL). Sin ella los datos se perderían.');
    process.exit(1);
  }
  return memoryStore();
}

module.exports = { createStore, memoryStore };

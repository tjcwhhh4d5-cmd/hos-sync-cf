import { DatabaseSync } from 'node:sqlite';

function isWriteSql(sql) {
  return /^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE)\b/i.test(sql);
}

class SqliteD1Statement {
  constructor(shim, sql, values = []) {
    this.shim = shim;
    this.sql = sql;
    this.values = values;
  }

  bind(...values) {
    return new SqliteD1Statement(this.shim, this.sql, values);
  }

  _recordStats() {
    this.shim.stats.queries += 1;
    if (isWriteSql(this.sql)) {
      this.shim.stats.writes += 1;
    } else {
      this.shim.stats.reads += 1;
    }
    this.shim.stats.history.push(this.sql.trim());
  }

  _execRaw() {
    this._recordStats();
    const stmt = this.shim.db.prepare(this.sql);
    const trimmed = this.sql.trim();
    if (/^(SELECT|PRAGMA|WITH)\b/i.test(trimmed) || /\bRETURNING\b/i.test(trimmed)) {
      const results = stmt.all(...this.values);
      return { success: true, results, meta: { changes: 0 } };
    }
    const info = stmt.run(...this.values);
    return {
      success: true,
      results: [],
      meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid || 0) },
    };
  }

  async run() {
    return this._execRaw();
  }

  async all() {
    this._recordStats();
    const results = this.shim.db.prepare(this.sql).all(...this.values);
    return { success: true, results, meta: { changes: 0 } };
  }

  async first() {
    this._recordStats();
    return this.shim.db.prepare(this.sql).get(...this.values) || null;
  }
}

export class SqliteD1Shim {
  constructor() {
    this.db = new DatabaseSync(':memory:');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.stats = { queries: 0, reads: 0, writes: 0, history: [] };
    this.beforeBatchHook = null;
  }

  resetStats() {
    this.stats = { queries: 0, reads: 0, writes: 0, history: [] };
  }

  prepare(sql) {
    return new SqliteD1Statement(this, sql);
  }

  async batch(statements) {
    if (this.beforeBatchHook) {
      await this.beforeBatchHook(statements);
    }
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const out = [];
      for (const stmt of statements) {
        out.push(stmt._execRaw());
      }
      this.db.exec('COMMIT;');
      return out;
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }
}

export class MemoryR2Bucket {
  constructor() {
    this.objects = new Map();
  }

  async put(key, data, options = {}) {
    const bytes = data instanceof Uint8Array ? new Uint8Array(data) : new Uint8Array(data);
    this.objects.set(key, {
      bytes,
      size: bytes.byteLength,
      httpMetadata: options.httpMetadata || {},
      uploaded: new Date(),
    });
  }

  async head(key) {
    const obj = this.objects.get(key);
    if (!obj) return null;
    return { key, size: obj.size, httpMetadata: obj.httpMetadata, uploaded: obj.uploaded };
  }

  async get(key) {
    const obj = this.objects.get(key);
    if (!obj) return null;
    return {
      key,
      size: obj.size,
      httpMetadata: obj.httpMetadata,
      uploaded: obj.uploaded,
      body: obj.bytes,
    };
  }

  async delete(key) {
    this.objects.delete(key);
  }

  async list({ prefix = '', limit = 100 } = {}) {
    const objects = [];
    for (const [key, obj] of this.objects.entries()) {
      if (!key.startsWith(prefix)) continue;
      objects.push({ key, size: obj.size, uploaded: obj.uploaded });
      if (objects.length >= limit) break;
    }
    return { objects, truncated: false };
  }
}

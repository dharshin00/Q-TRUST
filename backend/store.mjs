import { DatabaseSync } from 'node:sqlite';
import { canonical, digest } from '../security/crypto.mjs';

const migration = `
CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, role TEXT NOT NULL, public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL, status TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS nonces(agent TEXT, nonce TEXT, expires INTEGER, PRIMARY KEY(agent, nonce));
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind TEXT NOT NULL,
  agent TEXT NOT NULL, data TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS event_window ON events(agent, kind, time);
CREATE TABLE IF NOT EXISTS memory(owner TEXT, name TEXT, version INTEGER, origin TEXT, content TEXT,
  integrity TEXT, quarantined INTEGER DEFAULT 0, PRIMARY KEY(owner,name,version));
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, sender TEXT, recipient TEXT,
  expires INTEGER, envelope TEXT);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, agent TEXT, binding TEXT, expires INTEGER,
  state TEXT, used INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, agent TEXT, tool TEXT, time INTEGER);
CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY, value TEXT);
PRAGMA user_version = 1;
`;

export class Store {
  constructor(filename) {
    this.db = new DatabaseSync(filename);
    this.db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;');
    const version = this.db.prepare('PRAGMA user_version').get().user_version;
    if (version > 1) throw new Error('Unsupported database schema');
    if (version === 0) this.transaction(() => this.db.exec(migration));
  }
  get(sql, ...parameters) { return this.db.prepare(sql).get(...parameters); }
  all(sql, ...parameters) { return this.db.prepare(sql).all(...parameters); }
  run(sql, ...parameters) { return this.db.prepare(sql).run(...parameters); }

  transaction(work) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  event(time, kind, agent, data) {
    const last = this.get('SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1');
    const record = { seq: (last?.seq ?? 0) + 1, time, kind, agent,
      data: canonical(data), previous: last?.hash ?? 'genesis' };
    this.run('INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)', ...Object.values(record), digest(canonical(record)));
  }

  verify() {
    let count = 0;
    let head = 'genesis';
    for (const { hash, ...record } of this.db.prepare('SELECT * FROM events ORDER BY seq').iterate()) {
      if (record.seq !== count + 1 || record.previous !== head || digest(canonical(record)) !== hash) {
        return { valid: false, count, head, brokenAt: record.seq };
      }
      count++;
      head = hash;
    }
    return { valid: true, count, head };
  }
}

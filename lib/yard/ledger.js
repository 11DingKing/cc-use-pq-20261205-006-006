import { DatabaseSync } from 'node:sqlite';

// Yard custody records live in the recipient's existing diary database.
// The diary is never deleted: these tables are the durable audit trail for
// what was claimed, verified, handed over, blocked, or learned as withdrawn.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS yard_handovers (
  endpoint TEXT NOT NULL,
  credential TEXT NOT NULL,
  delivery INTEGER NOT NULL,
  staging_path TEXT NOT NULL,
  reading_path TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  envelope_digest TEXT NOT NULL,
  basis TEXT NOT NULL,
  handed_at INTEGER NOT NULL,
  PRIMARY KEY(endpoint, credential, delivery)
) STRICT;

CREATE TABLE IF NOT EXISTS yard_checks (
  id INTEGER PRIMARY KEY,
  endpoint TEXT NOT NULL,
  credential TEXT NOT NULL,
  delivery INTEGER NOT NULL,
  at INTEGER NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('handed', 'already-handed', 'blocked', 'waiting')),
  server_status TEXT,
  reason TEXT,
  detail TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS yard_checks_delivery
  ON yard_checks(endpoint, credential, delivery, id);

CREATE TABLE IF NOT EXISTS yard_dispositions (
  endpoint TEXT NOT NULL,
  credential TEXT NOT NULL,
  delivery INTEGER NOT NULL,
  observed_status TEXT NOT NULL,
  reason TEXT,
  event_id INTEGER,
  learned_at INTEGER NOT NULL,
  facts TEXT NOT NULL,
  PRIMARY KEY(endpoint, credential, delivery, observed_status)
) STRICT;
CREATE INDEX IF NOT EXISTS yard_dispositions_delivery
  ON yard_dispositions(endpoint, credential, delivery, learned_at);
`;

export function openYardLedger(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout = 3500; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    db.exec(SCHEMA);
  } catch (error) {
    db.close();
    throw error;
  }

  const handoverByKey = db.prepare(`
    SELECT * FROM yard_handovers WHERE endpoint = ? AND credential = ? AND delivery = ?`);
  const handoverByDelivery = db.prepare('SELECT * FROM yard_handovers WHERE delivery = ? ORDER BY handed_at DESC LIMIT 1');
  const insertHandover = db.prepare(`
    INSERT INTO yard_handovers(endpoint, credential, delivery, staging_path, reading_path,
      content_digest, envelope_digest, basis, handed_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  const insertCheck = db.prepare(`
    INSERT INTO yard_checks(endpoint, credential, delivery, at, outcome, server_status, reason, detail)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
  const latestCheck = db.prepare(`
    SELECT * FROM yard_checks WHERE endpoint = ? AND credential = ? AND delivery = ?
    ORDER BY id DESC LIMIT 1`);
  const latestDisposition = db.prepare(`
    SELECT * FROM yard_dispositions WHERE endpoint = ? AND credential = ? AND delivery = ?
    ORDER BY learned_at DESC, rowid DESC LIMIT 1`);
  const upsertDisposition = db.prepare(`
    INSERT INTO yard_dispositions(endpoint, credential, delivery, observed_status, reason, event_id,
      learned_at, facts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(endpoint, credential, delivery, observed_status) DO UPDATE SET
      reason = excluded.reason, event_id = excluded.event_id,
      learned_at = excluded.learned_at, facts = excluded.facts`);

  return {
    close: () => db.close(),
    getHandover({ endpoint, credential, delivery }) {
      return handoverByKey.get(endpoint, credential, delivery) ?? null;
    },
    findHandoverByDelivery(delivery) {
      return handoverByDelivery.get(delivery) ?? null;
    },
    putHandover(record) {
      insertHandover.run(
        record.endpoint, record.credential, record.delivery, record.stagingPath, record.readingPath,
        record.contentDigest, record.envelopeDigest, JSON.stringify(record.basis), record.handedAt,
      );
    },
    addCheck(record) {
      const result = insertCheck.run(
        record.endpoint, record.credential, record.delivery, record.at, record.outcome,
        record.serverStatus ?? null, record.reason ?? null, JSON.stringify(record.detail ?? {}),
      );
      return Number(result.lastInsertRowid);
    },
    latestCheck(key) {
      return latestCheck.get(key.endpoint, key.credential, key.delivery) ?? null;
    },
    listChecks() {
      return db.prepare('SELECT * FROM yard_checks ORDER BY id').all();
    },
    latestDisposition(key) {
      return latestDisposition.get(key.endpoint, key.credential, key.delivery) ?? null;
    },
    listDispositions() {
      return db.prepare('SELECT * FROM yard_dispositions ORDER BY learned_at, rowid').all();
    },
    upsertDisposition(record) {
      upsertDisposition.run(
        record.endpoint, record.credential, record.delivery, record.observedStatus, record.reason ?? null,
        record.eventId ?? null, record.learnedAt, JSON.stringify(record.facts ?? {}),
      );
    },
    listHandovers() {
      return db.prepare('SELECT * FROM yard_handovers ORDER BY handed_at, delivery').all();
    },
  };
}

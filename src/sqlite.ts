import { createRequire } from "node:module";
import type { DatabaseSync } from "node:sqlite";
import { UserError } from "./model.js";

const MAX_VALUE_BYTES = 50 * 1024 * 1024;

/**
 * node:sqlite prints an "experimental" warning on some Node versions. It's loaded lazily and that one
 * warning is filtered, so scans without SQLite sources stay quiet and other warnings still show.
 */
function loadSqlite(): typeof import("node:sqlite") {
  const original = process.emitWarning;
  process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
    const text = typeof warning === "string" ? warning : warning.message;
    if (/SQLite/i.test(text)) return;
    (original as (...a: unknown[]) => void).call(process, warning, ...rest);
  }) as typeof process.emitWarning;
  try {
    return createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
  } finally {
    process.emitWarning = original;
  }
}

/**
 * Editors keep their own login tokens next to chat state (Cursor: ItemTable "cursorAuth/accessToken").
 * Like other credential stores they're never scanned or rewritten: they aren't a leak, and redacting them
 * would log the user out.
 */
const CREDENTIAL_KEY = /^cursorAuth\//;
function isCredentialRow(row: Record<string, unknown>, columns: number): boolean {
  for (let i = 0; i < columns; i++) {
    const v = row[`c${i}`];
    if (typeof v === "string" && CREDENTIAL_KEY.test(v)) return true;
  }
  return false;
}

const quote = (name: string) => `"${name.replace(/"/g, '""')}"`;

export interface SqliteValue {
  table: string;
  column: string;
  rowid: number;
  value: string;
  blob: boolean;
}

export interface SqliteFile {
  /** Every text or blob value small enough to be chat content, decoded as UTF-8. */
  textValues(): Generator<SqliteValue>;
  /** Replaces one value, keeping its storage class (a BLOB stays a BLOB, so the owning app can still read it). */
  update(at: SqliteValue, value: string): void;
  /** The stored bytes of one value, to check that a UTF-8 round trip is lossless before rewriting it. */
  rawBytes(at: SqliteValue): Buffer | undefined;
  /** Throws when another process (usually the editor) has the database open for writing. */
  lockExclusive(): void;
  commit(): void;
  close(): void;
}

export function openSqlite(path: string, opts: { readOnly: boolean }): SqliteFile {
  const { DatabaseSync } = loadSqlite();
  let db: DatabaseSync;
  try {
    db = new DatabaseSync(path, { readOnly: opts.readOnly, timeout: 0 });
  } catch (err) {
    throw new UserError(`Could not open ${path} as SQLite: ${(err as Error).message}`);
  }
  return {
    *textValues() {
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all() as { name: string }[];
      for (const { name } of tables) {
        const columns = db.prepare(`PRAGMA table_info(${quote(name)})`).all() as { name: string; type: string }[];
        const textual = columns.filter((c) => !/INT|REAL|NUM|FLOAT|DOUBLE|BOOL/i.test(c.type));
        if (textual.length === 0) continue;
        let rows: Record<string, unknown>[];
        try {
          const select = textual
            .map((c, i) => `CASE WHEN length(${quote(c.name)}) <= ${MAX_VALUE_BYTES} THEN CAST(${quote(c.name)} AS TEXT) END AS c${i}, typeof(${quote(c.name)}) AS t${i}`)
            .join(", ");
          rows = db.prepare(`SELECT rowid AS __rowid, ${select} FROM ${quote(name)}`).all() as Record<string, unknown>[];
        } catch {
          continue; // WITHOUT ROWID tables or virtual tables: skip rather than guess
        }
        for (const row of rows) {
          if (isCredentialRow(row, textual.length)) continue;
          for (let i = 0; i < textual.length; i++) {
            const value = row[`c${i}`];
            if (typeof value === "string" && value.length > 0) {
              yield { table: name, column: (textual[i] as { name: string }).name, rowid: Number(row.__rowid), value, blob: row[`t${i}`] === "blob" };
            }
          }
        }
      }
    },
    update(at, value) {
      const stored = at.blob ? Buffer.from(value, "utf8") : value;
      db.prepare(`UPDATE ${quote(at.table)} SET ${quote(at.column)} = ? WHERE rowid = ?`).run(stored, at.rowid);
    },
    rawBytes(at) {
      const row = db.prepare(`SELECT CAST(${quote(at.column)} AS BLOB) AS v FROM ${quote(at.table)} WHERE rowid = ?`).get(at.rowid) as { v?: Uint8Array } | undefined;
      return row?.v ? Buffer.from(row.v) : undefined;
    },
    lockExclusive() {
      db.exec("BEGIN EXCLUSIVE");
    },
    commit() {
      db.exec("COMMIT");
    },
    close() {
      db.close();
    },
  };
}

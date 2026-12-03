import type { Clock } from '../../domain/ports.js';
import type { Db } from './sqlite.js';

export const CLIENT_ERROR_KINDS = ['error', 'unhandledrejection', 'render', 'boot'] as const;
export type ClientErrorKind = (typeof CLIENT_ERROR_KINDS)[number];

export interface ClientErrorReport {
  readonly kind: ClientErrorKind;
  readonly message: string;
  readonly url?: string | undefined;
  readonly userAgent?: string | undefined;
}

/**
 * Errors reported by browsers running the web UI. Kept bounded: only the newest `maxRows` rows survive, so a broken
 * release reporting from every browser cannot grow the database.
 *
 *   sqlite3 code-guardian.db "SELECT datetime(at/1000,'unixepoch'), kind, message, url FROM client_errors ORDER BY at DESC LIMIT 20"
 *
 * (`at` is Unix epoch in milliseconds.)
 */
export class SqliteClientErrorStore {
  private readonly insert;
  private readonly trim;

  constructor(
    db: Db,
    private readonly maxRows = 10_000,
    private readonly now: Clock = Date.now,
  ) {
    this.insert = db.prepare<{ at: number; kind: string; message: string; url: string | null; userAgent: string | null }>(
      'INSERT INTO client_errors (at, kind, message, url, user_agent) VALUES (@at, @kind, @message, @url, @userAgent)',
    );
    this.trim = db.prepare<{ keepFrom: number | bigint }>('DELETE FROM client_errors WHERE id < @keepFrom');
  }

  record(report: ClientErrorReport): void {
    const { lastInsertRowid } = this.insert.run({
      at: this.now(),
      kind: report.kind,
      message: report.message,
      url: report.url ?? null,
      userAgent: report.userAgent ?? null,
    });
    // ids only grow (AUTOINCREMENT), so "newest maxRows" is an id range; trimming every 100th insert keeps it cheap.
    const id = Number(lastInsertRowid);
    if (id % 100 === 0) this.trim.run({ keepFrom: id - this.maxRows + 1 });
  }
}

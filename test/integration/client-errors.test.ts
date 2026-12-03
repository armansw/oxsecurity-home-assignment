import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ScanService } from '../../src/application/scan.service.js';
import { SqliteClientErrorStore } from '../../src/infrastructure/db/sqlite-client-error.store.js';
import { SqliteScanStore } from '../../src/infrastructure/db/sqlite-scan.store.js';
import { openDatabase, type Db } from '../../src/infrastructure/db/sqlite.js';
import { buildApp } from '../../src/interfaces/http/app.js';

interface Row {
  at: number;
  kind: string;
  message: string;
  url: string | null;
  user_agent: string | null;
}

describe('POST /api/client-errors', () => {
  let db: Db;
  let app: FastifyInstance;

  beforeEach(async () => {
    db = openDatabase(':memory:');
    const store = new SqliteScanStore(db);
    app = await buildApp({
      service: new ScanService(store, { allowedHosts: ['github.com'], maxQueued: 10 }),
      store,
      readiness: () => Promise.resolve({}),
      logger: false,
      responsePageSize: 10,
      rateLimitPerMinute: 100,
      graphiql: false,
      clientErrors: new SqliteClientErrorStore(db, 10_000, () => 1_700_000_000_123),
    });
  });
  afterEach(async () => {
    await app.close();
    db.close();
  });

  const post = (payload: unknown, ip = '10.0.0.1') =>
    app.inject({ method: 'POST', url: '/api/client-errors', payload: payload as object, remoteAddress: ip, headers: { 'user-agent': 'TestBrowser/1.0' } });
  const rows = () => db.prepare<[], Row>('SELECT at, kind, message, url, user_agent FROM client_errors ORDER BY id').all();

  it('stores a report with its time in epoch milliseconds and the browser user agent', async () => {
    const res = await post({ kind: 'render', message: 'TypeError: x is undefined', url: 'https://example.test/scan/1' });
    expect(res.statusCode).toBe(204);
    expect(rows()).toEqual([{ at: 1_700_000_000_123, kind: 'render', message: 'TypeError: x is undefined', url: 'https://example.test/scan/1', user_agent: 'TestBrowser/1.0' }]);
  });

  it('answers 204 to junk without storing it, and truncates long messages', async () => {
    expect((await post({ kind: 'nope', message: 'x' })).statusCode).toBe(204);
    expect((await post({ kind: 'error' })).statusCode).toBe(204);
    expect(rows()).toHaveLength(0);
    await post({ kind: 'error', message: 'y'.repeat(5000) });
    expect(rows()[0]?.message).toHaveLength(1000);
  });

  it('rate-limits per IP and kind, so a burst of one kind does not hide another', async () => {
    for (let i = 0; i < 20; i += 1) expect((await post({ kind: 'render', message: `loop ${String(i)}` })).statusCode).toBe(204);
    expect((await post({ kind: 'render', message: 'one too many' })).statusCode).toBe(429);
    expect((await post({ kind: 'boot', message: 'bundle never started' })).statusCode).toBe(204); // same IP, other kind
    expect((await post({ kind: 'render', message: 'other household' }, '10.0.0.2')).statusCode).toBe(204);
    expect(rows().filter((r) => r.kind === 'boot')).toHaveLength(1);
  });

  it('keeps only the newest rows', () => {
    const store = new SqliteClientErrorStore(db, 50);
    for (let i = 0; i < 300; i += 1) store.record({ kind: 'error', message: String(i) });
    const left = rows();
    expect(left.length).toBeLessThanOrEqual(150);
    expect(left.at(-1)?.message).toBe('299');
  });
});

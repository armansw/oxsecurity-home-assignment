import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { CLIENT_ERROR_KINDS, type SqliteClientErrorStore } from '../../infrastructure/db/sqlite-client-error.store.js';

const ClientErrorBody = z.object({
  kind: z.enum(CLIENT_ERROR_KINDS),
  // Truncated rather than rejected: a long stack trace is still worth keeping.
  message: z.string().min(1).transform((s) => s.slice(0, 1000)),
  url: z
    .string()
    .optional()
    .transform((s) => s?.slice(0, 500)),
});

export interface ClientErrorRouteDeps {
  readonly store: SqliteClientErrorStore;
  /** Reports per minute, per client IP and error kind. */
  readonly perMinute: number;
}

/**
 * POST /api/client-errors: the web UI reports its own failures (uncaught errors, rejected promises, render crashes,
 * and a bundle that never started). Always 204: a reporter must never cause another error in the page.
 *
 * Rate-limited per IP *and kind*: one tab looping on a render error must not use up the budget that would report a
 * different failure from the same network (an office or a carrier NAT shares one address).
 */
export function registerClientErrorRoutes(app: FastifyInstance, deps: ClientErrorRouteDeps): void {
  app.post(
    '/api/client-errors',
    {
      bodyLimit: 16 * 1024, // room for a stack trace; stored messages are cut to 1,000 characters
      config: {
        rateLimit: {
          max: deps.perMinute,
          timeWindow: '1 minute',
          hook: 'preHandler', // the body (and so the kind) is parsed by then
          keyGenerator: (req: FastifyRequest) => `${req.ip}|${kindOf(req.body)}`,
        },
      },
    },
    async (request, reply) => {
      const body = ClientErrorBody.safeParse(request.body);
      if (body.success) {
        const ua = request.headers['user-agent'];
        deps.store.record({ ...body.data, userAgent: typeof ua === 'string' ? ua.slice(0, 300) : undefined });
      }
      return reply.code(204).send();
    },
  );
}

function kindOf(body: unknown): string {
  const kind = (body as { kind?: unknown } | null)?.kind;
  return typeof kind === 'string' && (CLIENT_ERROR_KINDS as readonly string[]).includes(kind) ? kind : 'other';
}

// Worker entry: HTTP glue (PHP src/bootstrap.php) and the hourly Cron Trigger (PHP bin/cron.php).
import { App, Env, StreamedJson } from './app';
import { migrate } from './schema';
import { runUpdate, UpdateEnv } from './update';

const MAX_BODY_BYTES = 6 * 1024 * 1024; // PHP reads at most 6 MB of the request body

const HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000',
};

/** PHP parse_str() for the parameters the API reads: plain values and name[] lists. */
function parseQuery(search: URLSearchParams): Record<string, unknown> {
  const q: Record<string, unknown> = {};
  for (const [k, v] of search) {
    if (k.endsWith('[]')) {
      const name = k.slice(0, -2);
      const list = Array.isArray(q[name]) ? (q[name] as unknown[]) : [];
      list.push(v);
      q[name] = list;
    } else {
      q[k] = v;
    }
  }
  return q;
}

/**
 * Test mode (MMCC_TEST_MODE = "1", only ever set by tests/api/run-workers.sh) lets the shared API tests
 * set the server's clock and the caller's IP with X-MMCC-Test-Now and X-MMCC-Test-IP. Never set it on a
 * deployed Worker: anyone could then dodge the rate limits and the request time check.
 */
function testMode(env: Env): boolean {
  return env.MMCC_TEST_MODE === '1';
}

/**
 * The request body, at most MAX_BODY_BYTES of it (as PHP reads at most 6 MB). A body that says it is bigger is refused
 * before any of it is read; otherwise it is read piece by piece and cut at the limit, so a 100 MB body (the most
 * Cloudflare passes on) never sits in the isolate's memory.
 */
async function readBody(req: Request): Promise<Uint8Array | null> {
  const declared = req.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > MAX_BODY_BYTES) return null;
  if (req.body === null) return new Uint8Array(0);
  const parts: Uint8Array[] = [];
  let n = 0;
  const reader = req.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const room = MAX_BODY_BYTES - n;
    parts.push(value.length > room ? value.subarray(0, room) : value);
    n += Math.min(value.length, room);
    if (n >= MAX_BODY_BYTES) {
      await reader.cancel().catch(() => {});
      break;
    }
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

async function serve(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  let status: number;
  let out: unknown;
  try {
    await migrate(env.DB);
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
    let now = Date.now();
    let ip = headers['cf-connecting-ip'] ?? '';
    let appEnv = env;
    if (testMode(env)) {
      if (/^\d{1,16}$/.test(headers['x-mmcc-test-now'] ?? '')) now = Number(headers['x-mmcc-test-now']);
      if (headers['x-mmcc-test-ip']) ip = headers['x-mmcc-test-ip'];
      // the server-wide limits, for the tests of 507 server_full (PHP: the same headers in test mode)
      const mg = headers['x-mmcc-test-max-groups'];
      const mb = headers['x-mmcc-test-max-bytes'];
      if (mg !== undefined || mb !== undefined) appEnv = { ...env, ...(mg !== undefined ? { MAX_GROUPS: mg } : {}), ...(mb !== undefined ? { MAX_TOTAL_BYTES: mb } : {}) };
    }
    const body = await readBody(req);
    if (body === null) {
      return new Response(JSON.stringify({ error: 'too_large', message: 'too_large' }), { status: 413, headers: HEADERS });
    }
    const url = new URL(req.url);
    const app = new App(appEnv, now, (p) => ctx.waitUntil(p));
    [status, out] = await app.handle(req.method, url.pathname, parseQuery(url.searchParams), body, headers, ip);
  } catch (e) {
    console.error('mmcc:', e instanceof Error ? `${e.name}: ${e.message}` : e);
    [status, out] = [500, { error: 'server_error', message: 'internal error' }];
  }
  if (out instanceof StreamedJson) return new Response(out.body, { status, headers: HEADERS });
  return new Response(JSON.stringify(out), { status, headers: HEADERS });
}

export default {
  fetch: serve,
  async scheduled(_event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil((async () => {
      await migrate(env.DB);
      console.log('mmcc cleanup', JSON.stringify(await new App(env, Date.now()).cleanup()));
      // Self-update from signed releases (src/update.ts); off without the CF_DEPLOY_TOKEN secret.
      const u = await runUpdate(env as Env & UpdateEnv);
      if (u.outcome !== 'off' && u.outcome !== 'current') (u.outcome === 'error' || u.outcome === 'rolled_back' ? console.error : console.log)('mmcc update', JSON.stringify(u));
    })());
  },
} satisfies ExportedHandler<Env>;

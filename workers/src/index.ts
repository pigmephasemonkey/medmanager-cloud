// Worker entry: HTTP glue (PHP src/bootstrap.php) and the hourly Cron Trigger (PHP bin/cron.php).
import { App, Env, StreamedJson } from './app';
import { migrate } from './schema';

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

async function serve(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  let status: number;
  let out: unknown;
  try {
    await migrate(env.DB);
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => (headers[k.toLowerCase()] = v));
    let now = Date.now();
    let ip = headers['cf-connecting-ip'] ?? '';
    if (testMode(env)) {
      if (/^\d{1,16}$/.test(headers['x-mmcc-test-now'] ?? '')) now = Number(headers['x-mmcc-test-now']);
      if (headers['x-mmcc-test-ip']) ip = headers['x-mmcc-test-ip'];
    }
    let body = new Uint8Array(await req.arrayBuffer());
    if (body.length > MAX_BODY_BYTES) body = body.subarray(0, MAX_BODY_BYTES);
    const url = new URL(req.url);
    const app = new App(env, now, (p) => ctx.waitUntil(p));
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
    })());
  },
} satisfies ExportedHandler<Env>;

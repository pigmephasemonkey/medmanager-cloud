// Deploys the Workers version of the MedManager Cloud Connect server to your Cloudflare account.
// Run it through deploy.sh (macOS, Linux) or deploy.cmd (Windows), which check Node first:
//   sh deploy.sh [--public-url https://your.domain] [--key-file <path>] [--cron-key-file <path>]
//
// Steps: npm install; wrangler login (if needed); wrangler deploy; on the first install, make SERVER_KEY, CRON_KEY
// and MOVE_KEY and pipe each straight into `wrangler secret put` (never printed), and save one copy of SERVER_KEY
// and CRON_KEY to a file you choose; set PUBLIC_URL (as a secret, so later plain `wrangler deploy` runs and Workers Builds keep
// it); then run tests/api/smoke.mjs against the address. Running it again redeploys and keeps existing secrets.
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const wranglerJs = join(here, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
const env = { ...process.env, WRANGLER_SEND_METRICS: process.env.WRANGLER_SEND_METRICS ?? 'false' };
const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

const say = (s) => console.log(`\n==> ${s}`);
const fail = (s) => {
  console.error(`\nERROR: ${s}`);
  process.exit(1);
};

/** Runs wrangler with the terminal attached (login, deploy prompts). */
function wranglerInteractive(...a) {
  const r = spawnSync(process.execPath, [wranglerJs, ...a], { cwd: here, env, stdio: 'inherit' });
  return r.status ?? 1;
}

/** Runs wrangler and returns its output (out: stdout + stderr; stdout alone), also showing it when show is true. */
function wranglerCapture(a, { input, show = false } = {}) {
  return new Promise((res) => {
    const p = spawn(process.execPath, [wranglerJs, ...a], { cwd: here, env, stdio: [input === undefined ? 'inherit' : 'pipe', 'pipe', 'pipe'] });
    let out = '';
    let stdout = '';
    p.stdout.on('data', (d) => { out += d; stdout += d; if (show) process.stdout.write(d); });
    p.stderr.on('data', (d) => { out += d; if (show) process.stderr.write(d); });
    if (input !== undefined) p.stdin.end(input);
    p.on('close', (code) => res({ code: code ?? 1, out, stdout }));
  });
}

async function ask(question, fallback = '') {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question(question)).trim();
  rl.close();
  return a || fallback;
}

/** Pipes a value into `wrangler secret put NAME`; the value is never printed. */
async function putSecret(name, value) {
  const r = await wranglerCapture(['secret', 'put', name], { input: value });
  if (r.code !== 0) fail(`wrangler secret put ${name} failed:\n${r.out.replaceAll(value, '<hidden>')}`);
  console.log(`  ${name} set`);
}

// ---------------------------------------------------------------- npm install
say('npm install');
{
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const r = spawnSync(npm, ['install', '--no-audit', '--no-fund'], { cwd: here, stdio: 'inherit', shell: process.platform === 'win32' });
  if (r.status !== 0) fail('npm install failed');
}
if (!existsSync(wranglerJs)) fail('wrangler is not installed in node_modules');

// ---------------------------------------------------------------- login
say('Cloudflare login');
{
  const who = await wranglerCapture(['whoami']);
  if (/not authenticated/i.test(who.out)) {
    if (wranglerInteractive('login') !== 0) fail('wrangler login failed');
  } else {
    console.log(who.out.split('\n').filter((l) => /logged in|email|account/i.test(l)).slice(0, 3).join('\n') || 'Logged in.');
  }
}

// ---------------------------------------------------------------- deploy
say('wrangler deploy');
const deploy = await wranglerCapture(['deploy'], { show: true });
if (deploy.code !== 0) {
  fail('wrangler deploy failed. If it says R2 is not enabled: open R2 in the Cloudflare dashboard once and add the R2 '
    + 'subscription (its free tier applies), then run this again. If it asks for a workers.dev subdomain, run '
    + '`npx wrangler deploy` once by hand, answer the question, then run this again.');
}
const printed = (deploy.out.match(/https:\/\/[a-z0-9.-]+\.workers\.dev/i) || [])[0];
let publicUrl = (opt('--public-url') || printed || '').replace(/\/+$/, '');
if (!publicUrl && !opt('--public-url')) publicUrl = (await ask('Server address (e.g. https://medmanager-cloud.<you>.workers.dev or your custom domain): ')).replace(/\/+$/, '');
if (!/^https:\/\/[a-z0-9.-]+(\/[A-Za-z0-9._~\/-]*)?$/i.test(publicUrl)) fail(`not an https address: ${publicUrl}`);

// ---------------------------------------------------------------- secrets
say('Secrets');
const list = await wranglerCapture(['secret', 'list', '--format', 'json']);
let have = [];
try {
  have = JSON.parse(list.stdout.slice(list.stdout.indexOf('['))).map((s) => s.name);
} catch {
  fail(`could not list the Worker's secrets:\n${list.out}`);
}
// CRON_KEY is the operator key for POST /v1/admin/purge (the way to empty a group's mailbox) and /v1/cron, sent in
// the X-Cron-Key header. A new one goes into the same copy file as SERVER_KEY (or its own file when SERVER_KEY
// exists already), since wrangler can't show a secret again.
const cronKey = have.includes('CRON_KEY') ? null : randomBytes(32).toString('base64url');
const cronLines = (k) => `CRON_KEY (for POST /v1/admin/purge and /v1/cron, header X-Cron-Key):\n${k}\n`;
if (!have.includes('SERVER_KEY')) {
  console.log('First install: making SERVER_KEY, CRON_KEY and MOVE_KEY.');
  console.log('SERVER_KEY encrypts stored recovery backups. Without it they can\'t be opened, so one copy goes into a file now.');
  const def = resolve(process.env.HOME || process.env.USERPROFILE || here, 'medmanager-cloud-SERVER_KEY.txt');
  let keyFile = opt('--key-file') || await ask(`Save the copy of SERVER_KEY to [${def}]: `, def);
  keyFile = resolve(keyFile);
  if (existsSync(keyFile)) fail(`${keyFile} exists already; choose another file (nothing was changed).`);
  const serverKey = randomBytes(32).toString('base64url');
  writeFileSync(keyFile, `MedManager Cloud Connect server (Cloudflare Worker) SERVER_KEY, made ${new Date().toISOString()}.\n`
    + `Keep this file somewhere safe (a password manager), then delete it from this computer.\n${serverKey}\n`
    + (cronKey !== null ? cronLines(cronKey) : ''), { mode: 0o600, flag: 'wx' });
  console.log(`  copy saved to ${keyFile}${cronKey !== null ? ' (with CRON_KEY)' : ''}`);
  await putSecret('SERVER_KEY', serverKey);
} else {
  console.log('  SERVER_KEY exists: kept (it is never replaced).');
  if (cronKey !== null) {
    const def = resolve(process.env.HOME || process.env.USERPROFILE || here, 'medmanager-cloud-CRON_KEY.txt');
    const cronFile = resolve(opt('--cron-key-file') || await ask(`Save the copy of the new CRON_KEY to [${def}]: `, def));
    if (existsSync(cronFile)) fail(`${cronFile} exists already; choose another file (nothing was changed).`);
    writeFileSync(cronFile, `MedManager Cloud Connect server (Cloudflare Worker), made ${new Date().toISOString()}.\n${cronLines(cronKey)}`, { mode: 0o600, flag: 'wx' });
    console.log(`  CRON_KEY copy saved to ${cronFile}`);
  }
}
if (cronKey !== null) await putSecret('CRON_KEY', cronKey);
if (!have.includes('MOVE_KEY')) {
  const der = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'der' });
  await putSecret('MOVE_KEY', Buffer.from(der).toString('base64url'));
}
const cfgText = readFileSync(join(here, 'wrangler.jsonc'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
if (/"vars"\s*:\s*\{[^}]*"PUBLIC_URL"/.test(cfgText)) {
  console.log('  PUBLIC_URL is set in wrangler.jsonc "vars": left as it is.');
} else if (have.includes('PUBLIC_URL') && !opt('--public-url')) {
  console.log('  PUBLIC_URL exists: kept (pass --public-url to change it, e.g. after adding a custom domain).');
} else {
  await putSecret('PUBLIC_URL', publicUrl);
}

// ---------------------------------------------------------------- smoke check
say(`Checking ${publicUrl}`);
const smoke = join(here, '..', 'tests', 'api', 'smoke.mjs');
if (!existsSync(smoke)) {
  console.log(`tests/api/smoke.mjs is not in this copy; check the address by hand: ${publicUrl}/v1/ping`);
  process.exit(0);
}
let ok = false;
for (let i = 0; i < 6 && !ok; i++) {
  if (i > 0) {
    console.log('  not answering yet (a new workers.dev address can take a minute); trying again in 10 s');
    await new Promise((r) => setTimeout(r, 10000));
  }
  ok = spawnSync(process.execPath, [smoke, publicUrl], { stdio: 'inherit' }).status === 0;
}
if (!ok) fail(`${publicUrl} did not answer like a Cloud Connect server. Check the Worker's logs in the dashboard, then run: node ../tests/api/smoke.mjs ${publicUrl}`);
console.log(`\nDone. In MedManager, open Cloud Connect and enter this server address:\n\n  ${publicUrl}\n`);

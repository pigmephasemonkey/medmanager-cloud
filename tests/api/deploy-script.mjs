// Checks workers/deploy.mjs against a fake wrangler (nothing reaches Cloudflare):
//   node tests/api/deploy-script.mjs
// First run: deploy, three secrets plus PUBLIC_URL piped in and never printed, one SERVER_KEY copy (mode 0600).
// Second run: keeps every secret. The real wrangler commands it uses (whoami, deploy, secret list --format json,
// secret put) are the ones wrangler 4.173 documents in --help.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, copyFileSync, writeFileSync, readFileSync, statSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const tmp = mkdtempSync(join(tmpdir(), 'mmcc-deploy-'));
const w = join(tmp, 'workers');
const fake = join(tmp, 'fake-wrangler'); // installed by deploy.mjs's own npm install, as a file: dependency
mkdirSync(join(fake, 'bin'), { recursive: true });
mkdirSync(w, { recursive: true });
mkdirSync(join(tmp, 'tests', 'api'), { recursive: true });
copyFileSync(join(root, 'workers', 'deploy.mjs'), join(w, 'deploy.mjs'));
copyFileSync(join(root, 'workers', 'wrangler.jsonc'), join(w, 'wrangler.jsonc'));
writeFileSync(join(w, 'package.json'), JSON.stringify({ name: 't', private: true, devDependencies: { wrangler: 'file:../fake-wrangler' } }));
writeFileSync(join(tmp, 'tests', 'api', 'smoke.mjs'), `import { appendFileSync } from 'node:fs';\nappendFileSync(${JSON.stringify(join(tmp, 'smoke.log'))}, process.argv[2] + '\\n');\n`);
const state = join(tmp, 'secrets.json');
writeFileSync(join(fake, 'bin', 'wrangler.js'), `
const fs = require('fs');
const state = ${JSON.stringify(state)};
const log = ${JSON.stringify(join(tmp, 'calls.log'))};
const s = fs.existsSync(state) ? JSON.parse(fs.readFileSync(state, 'utf8')) : {};
const a = process.argv.slice(2);
fs.appendFileSync(log, a.join(' ') + '\\n');
if (a[0] === 'whoami') { console.log('You are logged in with an OAuth Token, associated with the email test@example.com.'); }
else if (a[0] === 'deploy') { console.log('Uploaded medmanager-cloud\\nDeployed medmanager-cloud triggers\\n  https://medmanager-cloud.tester.workers.dev\\n  schedule: 17 * * * *'); }
else if (a[0] === 'secret' && a[1] === 'list') { console.error('▲ [WARNING] Proxy environment variables detected.'); console.log(JSON.stringify(Object.keys(s).map((name) => ({ name, type: 'secret_text' })))); }
else if (a[0] === 'secret' && a[1] === 'put') { let v = ''; process.stdin.on('data', (d) => v += d).on('end', () => { s[a[2]] = v; fs.writeFileSync(state, JSON.stringify(s)); console.log('✨ Success! Uploaded secret ' + a[2]); }); }
else { process.exit(1); }
`);
writeFileSync(join(fake, 'package.json'), '{"name":"wrangler","version":"0.0.0"}');

let fails = 0;
const check = (ok, what) => { if (!ok) { fails++; console.log('FAIL: ' + what); } };
const keyFile = join(tmp, 'key.txt');
const run = (extra = []) => spawnSync(process.execPath, [join(w, 'deploy.mjs'), '--key-file', keyFile, ...extra], { cwd: w, encoding: 'utf8', env: { ...process.env, HOME: tmp } });

let r = run();
const out1 = r.stdout + r.stderr;
check(r.status === 0, 'first run succeeds:\n' + out1);
const sec = JSON.parse(readFileSync(state, 'utf8'));
check(['SERVER_KEY', 'CRON_KEY', 'MOVE_KEY', 'PUBLIC_URL'].every((k) => k in sec), 'four secrets set ' + Object.keys(sec));
check(Buffer.from(sec.SERVER_KEY, 'base64url').length === 32 && Buffer.from(sec.CRON_KEY, 'base64url').length === 32, 'SERVER_KEY and CRON_KEY are 32 bytes');
check(sec.PUBLIC_URL === 'https://medmanager-cloud.tester.workers.dev', 'PUBLIC_URL from the deploy output');
check(Buffer.from(sec.MOVE_KEY, 'base64url').length > 60, 'MOVE_KEY is a PKCS#8 key');
for (const k of ['SERVER_KEY', 'CRON_KEY', 'MOVE_KEY']) check(!out1.includes(sec[k]), `${k} never printed`);
check(readFileSync(keyFile, 'utf8').includes(sec.SERVER_KEY) && (statSync(keyFile).mode & 0o777) === 0o600, 'SERVER_KEY copy saved, mode 0600');
check(readFileSync(keyFile, 'utf8').includes(sec.CRON_KEY), 'CRON_KEY copy saved with it (WRK-20)');
check(readFileSync(join(tmp, 'smoke.log'), 'utf8').trim() === 'https://medmanager-cloud.tester.workers.dev', 'smoke check ran against the address');

rmSync(keyFile);
r = run();
const sec2 = JSON.parse(readFileSync(state, 'utf8'));
check(r.status === 0 && JSON.stringify(sec2) === JSON.stringify(sec), 'second run keeps every secret:\n' + r.stdout + r.stderr);
check(!existsSync(keyFile), 'second run writes no key copy');
r = run(['--public-url', 'https://sync.example.com']);
check(r.status === 0 && JSON.parse(readFileSync(state, 'utf8')).PUBLIC_URL === 'https://sync.example.com', '--public-url changes PUBLIC_URL');
const calls = readFileSync(join(tmp, 'calls.log'), 'utf8');
check(!/login/.test(calls) && /secret list --format json/.test(calls), 'no login when logged in; secrets listed as JSON');

rmSync(tmp, { recursive: true, force: true });
console.log(fails === 0 ? 'OK: deploy.mjs checks passed' : 'FAILED');
process.exit(fails === 0 ? 0 : 1);

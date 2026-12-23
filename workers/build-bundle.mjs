// Builds the Worker release asset medmanager-cloud-worker-<version>.json: the bundle that wrangler would upload
// (`wrangler deploy --dry-run --minify`), as one JSON file the self-updater (src/update.ts) and API deploys read:
//   {"v":1,"version":"2026.1223.1","main_module":"index.js","compatibility_date":"...","compatibility_flags":[...],
//    "modules":[{"name":"index.js","type":"application/javascript+module","b64":"..."}, ...]}
// Usage (in workers/, after npm ci):  node build-bundle.mjs <out.json>
// tools/Publish-CloudRelease.ps1 runs it; the file's SHA-256 goes into the signed latest.json.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const out = process.argv[2];
if (!out) {
  console.error('usage: node build-bundle.mjs <out.json>');
  process.exit(2);
}
const here = new URL('.', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const version = readFileSync(join(here, '..', 'VERSION'), 'utf8').trim();
if (!/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(version)) throw new Error(`VERSION is not a release number: ${version}`);
// wrangler.jsonc: comments out, then JSON (no trailing commas in this file).
const cfgText = readFileSync(join(here, 'wrangler.jsonc'), 'utf8').replace(/^\s*\/\/.*$/gm, '').replace(/\s\/\/[^"\n]*$/gm, '');
const cfg = JSON.parse(cfgText);
const dir = mkdtempSync(join(tmpdir(), 'mmcc-bundle-'));
try {
  const wrangler = join(here, 'node_modules', 'wrangler', 'bin', 'wrangler.js');
  execFileSync(process.execPath, [wrangler, 'deploy', '--dry-run', '--minify', '--outdir', dir], {
    cwd: here, stdio: ['ignore', 'ignore', 'inherit'], env: { ...process.env, WRANGLER_SEND_METRICS: 'false', WRANGLER_HIDE_BANNER: 'true' },
  });
  const files = readdirSync(dir).filter((f) => !f.endsWith('.map') && f !== 'README.md').sort();
  if (!files.includes('index.js')) throw new Error('wrangler made no index.js');
  const modules = files.map((name) => ({
    name,
    type: name.endsWith('.js') ? 'application/javascript+module' : 'text/plain',
    b64: readFileSync(join(dir, name)).toString('base64'),
  }));
  const ver = modules.find((m) => m.name.endsWith('VERSION'));
  if (!ver || Buffer.from(ver.b64, 'base64').toString('utf8').trim() !== version) {
    throw new Error('the bundled workers/VERSION does not match VERSION');
  }
  const bundle = {
    v: 1,
    version,
    main_module: 'index.js',
    compatibility_date: cfg.compatibility_date,
    compatibility_flags: cfg.compatibility_flags ?? [],
    modules,
  };
  writeFileSync(out, JSON.stringify(bundle) + '\n');
  console.log(`${out}: Worker bundle ${version}, ${modules.length} modules`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

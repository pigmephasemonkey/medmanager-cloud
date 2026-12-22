// wrangler.jsonc "build" step: copies the repository's ../VERSION (the server release, e.g. 2026.1220.1) to
// workers/VERSION, which src/app.ts bundles. In a copy of only workers/ (the Deploy to Cloudflare button makes one)
// there is no ../VERSION and the committed workers/VERSION is used as it is. tools/Publish-CloudRelease.ps1 refuses a
// release whose workers/VERSION differs from VERSION, and tests/version.mjs checks the two match.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../VERSION', import.meta.url);
const here = new URL('./VERSION', import.meta.url);
if (existsSync(root)) {
  const v = readFileSync(root, 'utf8');
  if (!existsSync(here) || readFileSync(here, 'utf8') !== v) writeFileSync(here, v);
}

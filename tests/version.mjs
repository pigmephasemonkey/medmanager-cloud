// workers/VERSION is the copy of VERSION that the Workers server bundles (a Deploy-button copy holds only workers/):
//   node tests/version.mjs
import { readFileSync } from 'node:fs';

const root = readFileSync(new URL('../VERSION', import.meta.url), 'utf8').trim();
const workers = readFileSync(new URL('../workers/VERSION', import.meta.url), 'utf8').trim();
const app = readFileSync(new URL('../workers/src/app.ts', import.meta.url), 'utf8');
let fails = 0;
const check = (ok, what) => { if (!ok) { fails++; console.log('FAIL: ' + what); } };
check(/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(root), `VERSION is a release number: ${root}`);
check(workers === root, `workers/VERSION (${workers}) matches VERSION (${root}): copy VERSION to workers/VERSION`);
check(!/from '\.\.\/\.\.\//.test(app), 'workers/src/app.ts imports nothing from outside workers/');
console.log(fails === 0 ? 'OK: workers/VERSION matches VERSION' : 'FAILED');
process.exit(fails === 0 ? 0 : 1);

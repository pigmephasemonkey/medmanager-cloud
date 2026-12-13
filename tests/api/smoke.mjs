// Read-only check of a deployed server (PHP or Workers); writes nothing.
//   node tests/api/smoke.mjs https://your-server.example
const base = (process.argv[2] || process.env.MMCC_BASE_URL || '').replace(/\/+$/, '');
if (!base) {
  console.log('usage: node tests/api/smoke.mjs <server address>');
  process.exit(2);
}
let fails = 0;
const check = (ok, what) => { if (!ok) { fails++; console.log('FAIL: ' + what); } };
const get = async (path) => {
  const res = await fetch(base + path, { headers: { 'User-Agent': 'MedManager-CloudConnect/1.0', Accept: 'application/json' } });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* checked below */ }
  return [res.status, json, text];
};
let [st, r, text] = await get('/v1/ping');
check(st === 200 && r?.ok === true && typeof r.time === 'number', 'ping answers JSON: ' + text.slice(0, 120));
if (r?.time) check(Math.abs(r.time - Date.now()) < 5 * 60000, 'server clock within 5 minutes (signed requests need it)');
[st, r] = await get('/v1/devices');
check(st === 401 && r?.error === 'no_token', 'devices without a token is 401 no_token');
console.log(fails === 0 ? `OK: ${base} answers like a Cloud Connect server` : 'FAILED');
process.exit(fails === 0 ? 0 : 1);

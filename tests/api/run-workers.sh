#!/bin/sh
# Shared API tests against the Workers server, run locally by `wrangler dev` (Miniflare: local D1 and R2).
#   sh tests/api/run-workers.sh        (or: cd workers && npm test)
# Env: PORT (default 8788). Each run starts from an empty local database in a temporary folder.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PORT=${PORT:-8788}
TMP=$(mktemp -d)
LOG="$TMP/wrangler.log"
cd "$ROOT/workers"
[ -d node_modules ] || npm install --no-audit --no-fund
KEY=$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("base64url"))')
WRANGLER_SEND_METRICS=false setsid npx wrangler dev --ip 127.0.0.1 --port "$PORT" --persist-to "$TMP/state" \
  --var MMCC_TEST_MODE:1 --var CRON_KEY:cronsecret --var "SERVER_KEY:$KEY" --test-scheduled \
  --show-interactive-dev-session=false >"$LOG" 2>&1 &
SERVER=$!
# wrangler dev stops cleanly on Ctrl+C (SIGINT), not on SIGTERM; KILL is the fallback. Each kill may find
# nothing left to stop, so it must not fail: under set -e a failing command in the EXIT trap ends the
# script with status 1 even after every test passed.
stop() { kill -INT -$SERVER 2>/dev/null || true; sleep 2; kill -KILL -$SERVER 2>/dev/null || true; rm -rf "$TMP"; }
trap stop EXIT INT TERM
i=0
until curl -fsS "http://127.0.0.1:$PORT/v1/ping" >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -gt 300 ] && { cat "$LOG"; echo "wrangler dev did not start"; exit 1; }; sleep 0.2
done
MMCC_BASE_URL="http://127.0.0.1:$PORT" MMCC_CRON_KEY=cronsecret node "$ROOT/tests/api/suite.mjs"
# Signed key-exchange keys (dh_sig, PROTOCOL.md §6).
MMCC_BASE_URL="http://127.0.0.1:$PORT" node "$ROOT/tests/api/held.mjs"
# Envelopes in R2: a lost object is dropped, the daily sweep deletes objects without a packet row.
MMCC_BASE_URL="http://127.0.0.1:$PORT" MMCC_CRON_KEY=cronsecret MMCC_STATE="$TMP/state" node "$ROOT/tests/api/workers-r2.mjs"
# D1 budget (free plan: 100,000 rows written a day): the per-IP request counter is kept in memory, not in D1.
IPROWS=$(npx wrangler d1 execute medmanager-cloud --local --persist-to "$TMP/state" --json \
  --command "SELECT COUNT(*) AS n FROM rate_limits WHERE k LIKE 'ip:%'" 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>process.stdout.write(String(JSON.parse(s)[0].results[0].n)))')
if [ "$IPROWS" = "0" ]; then echo "OK: no per-IP rows written to D1"; else echo "FAILED: $IPROWS per-IP rows in D1"; exit 1; fi
# Migration 006 (pwp removed, PROTOCOL.md §11.2): applied by the server, its statement is the PHP one, and it clears a
# stored pwp in D1 and runs again without harm.
d1() { npx wrangler d1 execute medmanager-cloud --local --persist-to "$TMP/state" --json --command "$1" 2>/dev/null; }
first() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s)[0].results[0];process.stdout.write(r?String(Object.values(r)[0]):"")})'; }
STMT=$(node -e '
const fs = require("fs");
const ts = fs.readFileSync(process.argv[1], "utf8");
const m = /name: .006_clear_pwp.,\s*statements: \[\s*`([^`]*)`/.exec(ts);
const php = fs.readFileSync(process.argv[2], "utf8").replace(/^\s*--.*$/mg, "").trim().replace(/;$/, "");
if (!m || m[1] !== php) { console.error("006 differs: " + (m && m[1]) + " / " + php); process.exit(1); }
process.stdout.write(m[1]);' "$ROOT/workers/src/schema.ts" "$ROOT/migrations/006_clear_pwp.sql")
[ "$(d1 "SELECT COUNT(*) AS n FROM schema_migrations WHERE name = '006_clear_pwp'" | first)" = "1" ] || { echo "FAILED: 006 not applied"; exit 1; }
d1 "INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, created, updated) VALUES ('mig006', 'out', 'mig006', '{}', 'AA', 'AA', 'old-pwp-value', NULL, 'committed', 0, 0, 0)" >/dev/null
d1 "$STMT" >/dev/null; d1 "$STMT" >/dev/null
if [ "$(d1 "SELECT COUNT(*) AS n FROM moves WHERE order_hash = 'mig006' AND pwp = ''" | first)" = "1" ] && [ "$(d1 "SELECT COUNT(*) AS n FROM moves WHERE pwp <> ''" | first)" = "0" ]; then
  echo "OK: 006 clears a stored pwp and runs again without harm"
else echo "FAILED: 006"; exit 1; fi
d1 "DELETE FROM moves WHERE order_hash = 'mig006'" >/dev/null
# The hourly Cron Trigger runs the same cleanup.
curl -fsS "http://127.0.0.1:$PORT/__scheduled?cron=17+*+*+*+*" >/dev/null
sleep 1
if grep -q 'mmcc cleanup {"challenges"' "$LOG"; then echo "OK: Cron Trigger ran the cleanup"; else cat "$LOG"; echo "FAILED: Cron Trigger"; exit 1; fi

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
# The hourly Cron Trigger runs the same cleanup.
curl -fsS "http://127.0.0.1:$PORT/__scheduled?cron=17+*+*+*+*" >/dev/null
sleep 1
if grep -q 'mmcc cleanup {"challenges"' "$LOG"; then echo "OK: Cron Trigger ran the cleanup"; else cat "$LOG"; echo "FAILED: Cron Trigger"; exit 1; fi

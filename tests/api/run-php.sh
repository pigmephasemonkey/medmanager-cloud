#!/bin/sh
# Shared API tests against the PHP server: PHP's built-in web server in front of a MariaDB database.
#   sh tests/api/run-php.sh
# Env: MMCC_TEST_DSN / MMCC_TEST_USER / MMCC_TEST_PASS (defaults as tests/run.php), PORT (default 8081),
# MMCC_TEST_PREFIX (optional table prefix, config 'table_prefix').
# The database is the same test database tests/run.php uses; its tables are created on the first request.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PORT=${PORT:-8081}
TMP=$(mktemp -d)
LOG="$TMP/php.log"
KEY=$(php -r 'echo rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");')
DSN=${MMCC_TEST_DSN:-mysql:host=localhost;dbname=mmcc_test;charset=utf8mb4}
cat > "$TMP/config.php" <<EOF
<?php return [
  'dsn' => '$DSN', 'user' => '${MMCC_TEST_USER:-mmcc}', 'pass' => '${MMCC_TEST_PASS:-testpw}',
  'server_key' => '$KEY', 'cron_key' => 'cronsecret',
  'table_prefix' => '${MMCC_TEST_PREFIX:-}',
  'max_groups' => 1000000, // the test database keeps the groups of every earlier run
  'test_mode' => true, // lets the tests set the clock and caller IP; never on a live server
];
EOF
MMCC_CONFIG="$TMP/config.php" php -S "127.0.0.1:$PORT" "$ROOT/public/index.php" >"$LOG" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$TMP"' EXIT INT TERM # || true: see run-workers.sh
i=0
until curl -fsS "http://127.0.0.1:$PORT/v1/ping" >/dev/null 2>&1; do
  i=$((i + 1)); [ $i -gt 50 ] && { cat "$LOG"; echo "PHP server did not start"; exit 1; }; sleep 0.2
done
MMCC_BASE_URL="http://127.0.0.1:$PORT" MMCC_CRON_KEY=cronsecret node "$ROOT/tests/api/suite.mjs"
# Signed key-exchange keys (dh_sig, PROTOCOL.md §6).
MMCC_BASE_URL="http://127.0.0.1:$PORT" node "$ROOT/tests/api/held.mjs"

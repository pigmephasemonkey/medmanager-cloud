#!/bin/sh
# Move tests (tests/api/move.mjs) between two servers: two PHP servers, two Workers servers, and both mixes.
#   sh tests/api/run-move.sh                 (all four pairs)
#   sh tests/api/run-move.sh php-php         (or workers-workers, php-workers, workers-php)
# Env: MMCC_TEST_DSN / MMCC_TEST_DSN2 / MMCC_TEST_USER / MMCC_TEST_PASS for the two PHP databases
# (defaults: mmcc_test and mmcc_test2 on localhost, user mmcc, password testpw).
# Every server gets its own random move key and its own address as its public URL.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PAIRS=${*:-php-php workers-workers php-workers workers-php}
TMP=$(mktemp -d)
PIDS=""
WPIDS=""
stop() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  for p in $WPIDS; do kill -INT -"$p" 2>/dev/null || true; done
  [ -z "$WPIDS" ] || sleep 2
  for p in $WPIDS; do kill -KILL -"$p" 2>/dev/null || true; done
  rm -rf "$TMP"
}
trap stop EXIT INT TERM
newkey() { node -e 'const c=require("crypto");process.stdout.write(c.generateKeyPairSync("ec",{namedCurve:"P-256"}).privateKey.export({type:"pkcs8",format:"der"}).toString("base64url"))'; }
rand() { node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("base64url"))'; }
wait_up() {
  i=0
  until curl -fsS "http://127.0.0.1:$1/v1/ping" >/dev/null 2>&1; do
    i=$((i + 1)); [ $i -gt 300 ] && { cat "$2"; echo "server on port $1 did not start"; exit 1; }; sleep 0.2
  done
}
php_server() { # port dsn
  cat > "$TMP/config-$1.php" <<CFG
<?php return [
  'dsn' => '$2', 'user' => '${MMCC_TEST_USER:-mmcc}', 'pass' => '${MMCC_TEST_PASS:-testpw}',
  'server_key' => '$(rand)', 'cron_key' => 'cronsecret',
  'move_key' => '$(newkey)', 'public_url' => 'http://127.0.0.1:$1',
  'test_mode' => true,
];
CFG
  MMCC_CONFIG="$TMP/config-$1.php" php -S "127.0.0.1:$1" "$ROOT/public/index.php" >"$TMP/php-$1.log" 2>&1 &
  PIDS="$PIDS $!"
  wait_up "$1" "$TMP/php-$1.log"
}
workers_server() { # port
  (cd "$ROOT/workers" && WRANGLER_SEND_METRICS=false setsid npx wrangler dev --ip 127.0.0.1 --port "$1" \
    --inspector-port "$(($1 + 1000))" --persist-to "$TMP/state-$1" \
    --var MMCC_TEST_MODE:1 --var CRON_KEY:cronsecret --var "SERVER_KEY:$(rand)" \
    --var "MOVE_KEY:$(newkey)" --var "PUBLIC_URL:http://127.0.0.1:$1" \
    --show-interactive-dev-session=false >"$TMP/workers-$1.log" 2>&1) &
  WPIDS="$WPIDS $!"
}
case " $PAIRS " in *workers*) [ -d "$ROOT/workers/node_modules" ] || (cd "$ROOT/workers" && npm install --no-audit --no-fund) ;; esac
case " $PAIRS " in *php*)
  php_server 8091 "${MMCC_TEST_DSN:-mysql:host=localhost;dbname=mmcc_test;charset=utf8mb4}"
  php_server 8092 "${MMCC_TEST_DSN2:-mysql:host=localhost;dbname=mmcc_test2;charset=utf8mb4}" ;;
esac
case " $PAIRS " in *workers*)
  workers_server 8793; workers_server 8795
  wait_up 8793 "$TMP/workers-8793.log"; wait_up 8795 "$TMP/workers-8795.log" ;;
esac
FAIL=0
for pair in $PAIRS; do
  case $pair in
    php-php) A=8091 B=8092 ;;
    workers-workers) A=8793 B=8795 ;;
    php-workers) A=8091 B=8795 ;;
    workers-php) A=8793 B=8092 ;;
    *) echo "unknown pair $pair"; exit 2 ;;
  esac
  echo "== $pair"
  MMCC_OLD_URL="http://127.0.0.1:$A" MMCC_NEW_URL="http://127.0.0.1:$B" node "$ROOT/tests/api/move.mjs" || FAIL=1
done
if [ $FAIL -ne 0 ]; then for f in "$TMP"/*.log; do echo "--- $f"; grep -v -e " Accepted$" -e " Closing$" "$f" | tail -n 30; done; fi
exit $FAIL

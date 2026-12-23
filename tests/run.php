<?php
// Server tests: php tests/run.php  (needs a MariaDB database; env MMCC_TEST_DSN/USER/PASS)
declare(strict_types=1);
require dirname(__DIR__) . '/src/App.php';
require dirname(__DIR__) . '/src/Db.php';

use MmCloud\App;

$dsn = getenv('MMCC_TEST_DSN') ?: 'mysql:host=localhost;dbname=mmcc_test;charset=utf8mb4';
$opts = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_STRINGIFY_FETCHES => true];
// MMCC_TEST_PREFIX: run every test through the table prefix rewrite (config 'table_prefix', src/Db.php).
$prefix = getenv('MMCC_TEST_PREFIX') ?: '';
$db = $prefix === ''
    ? new PDO($dsn, getenv('MMCC_TEST_USER') ?: 'mmcc', getenv('MMCC_TEST_PASS') ?: 'testpw', $opts)
    : new MmCloud\PrefixedPdo($dsn, getenv('MMCC_TEST_USER') ?: 'mmcc', getenv('MMCC_TEST_PASS') ?: 'testpw', $opts, $prefix);
foreach ($db->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $t) {
    $db->exec("DROP TABLE `$t`");
}
App::migrate($db, dirname(__DIR__) . '/migrations');
App::migrate($db, dirname(__DIR__) . '/migrations'); // idempotent
// A run that stopped half way (PHP-3): 003 got two of its three columns, 004 one of its two, neither was recorded.
$db->exec("DELETE FROM schema_migrations WHERE name IN ('003_move.sql', '004_device_kind.sql')");
$db->exec('ALTER TABLE devices DROP COLUMN rotate_request');
$db->exec('ALTER TABLE devices DROP COLUMN holds_all');
$halfDone = null;
try {
    App::migrate($db, dirname(__DIR__) . '/migrations');
} catch (Throwable $e) {
    $halfDone = $e->getMessage();
}
$cols = $db->query('SELECT * FROM devices LIMIT 0');
$colNames = [];
for ($i = 0; $i < $cols->columnCount(); $i++) {
    $colNames[] = $cols->getColumnMeta($i)['name'];
}
$migRows = $db->query("SELECT COUNT(*) FROM schema_migrations WHERE name IN ('003_move.sql', '004_device_kind.sql')")->fetchColumn();

$config = ['server_key' => App::b64u(random_bytes(32)), 'cron_key' => 'cronsecret'];
$fails = 0;
$checks = 0;
function check(bool $ok, string $what): void
{
    global $fails, $checks;
    $checks++;
    if (!$ok) {
        $fails++;
        echo "FAIL: $what\n";
    }
}
check($halfDone === null, 'a half-finished migration run completes on the next run: ' . $halfDone);
check(in_array('rotate_request', $colNames, true) && in_array('holds_all', $colNames, true), 'the missing columns are added');
check((int) $migRows === 2, 'both migrations recorded after the re-run');
// 005 half done: devices.dh_sig made, retired_devices.dh_sig and moves.pwp2 not, nothing recorded
$db->exec("DELETE FROM schema_migrations WHERE name = '005_dh_sig_pwp2.sql'");
$db->exec('ALTER TABLE retired_devices DROP COLUMN dh_sig');
$db->exec('ALTER TABLE moves DROP COLUMN pwp2');
$halfDone = null;
try {
    App::migrate($db, dirname(__DIR__) . '/migrations');
} catch (Throwable $e) {
    $halfDone = $e->getMessage();
}
$colsOf = function (string $t) use ($db): array {
    $st = $db->query("SELECT * FROM $t LIMIT 0");
    $out = [];
    for ($i = 0; $i < $st->columnCount(); $i++) {
        $out[] = $st->getColumnMeta($i)['name'];
    }
    return $out;
};
check($halfDone === null && in_array('dh_sig', $colsOf('devices'), true) && in_array('dh_sig', $colsOf('retired_devices'), true)
    && in_array('pwp2', $colsOf('moves'), true), '005 completes on the next run: ' . $halfDone);
check((int) $db->query("SELECT COUNT(*) FROM schema_migrations WHERE name = '005_dh_sig_pwp2.sql'")->fetchColumn() === 1, '005 recorded');
// 006 clears the stored pwp (removed, PROTOCOL.md §11.2): a row the previous release wrote, then a second run
$db->exec("INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, created, updated)
    VALUES ('mig006', 'out', 'mig006', '{}', 'AA', 'AA', 'old-pwp-value', NULL, 'committed', 0, 0, 0)");
$pwpOf = fn(): string => (string) $db->query("SELECT pwp FROM moves WHERE order_hash = 'mig006'")->fetchColumn();
$reRun006 = function () use ($db): ?string {
    $db->exec("DELETE FROM schema_migrations WHERE name = '006_clear_pwp.sql'");
    try {
        App::migrate($db, dirname(__DIR__) . '/migrations');
    } catch (Throwable $e) {
        return $e->getMessage();
    }
    return null;
};
$e1 = $reRun006();
check($e1 === null && $pwpOf() === '', '006 clears a stored pwp: ' . $e1);
$e2 = $reRun006();
check($e2 === null && $pwpOf() === '' && (int) $db->query("SELECT COUNT(*) FROM schema_migrations WHERE name = '006_clear_pwp.sql'")->fetchColumn() === 1,
    '006 runs again without harm: ' . $e2);
$db->exec("DELETE FROM moves WHERE order_hash = 'mig006'");

final class Dev
{
    public $sign;
    public $dh;
    public string $signPub;
    public string $dhPub;
    public string $id;
    public ?string $token = null;

    public function __construct()
    {
        $o = ['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC];
        $this->sign = openssl_pkey_new($o);
        $this->dh = openssl_pkey_new($o);
        $this->signPub = self::spki($this->sign);
        $this->dhPub = self::spki($this->dh);
        $this->id = App::deviceIdOf($this->signPub);
    }

    private static function spki($k): string
    {
        $pem = openssl_pkey_get_details($k)['key'];
        return App::b64u(base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem)));
    }

    public function sig(string $msg): string
    {
        openssl_sign($msg, $s, $this->sign, OPENSSL_ALGO_SHA256);
        return App::b64u($s);
    }

    public function devJson(): array
    {
        return ['id' => $this->id, 'sign_pub' => $this->signPub, 'dh_pub' => $this->dhPub];
    }
}

$now = 1796900000000;
function call(string $m, string $path, $body = null, ?Dev $auth = null, string $ip = '10.0.0.1', ?int $at = null, array $h = []): array
{
    global $db, $config, $now;
    $app = new App($db, $config, $at ?? $now);
    if ($auth && $auth->token) {
        $h['authorization'] = 'Bearer ' . $auth->token;
    }
    return $app->handle($m, '/medmanager.stealthit.ca' . $path, is_string($body) ? $body : json_encode($body ?? new stdClass()), $h, $ip);
}
function signed(Dev $d, string $path, array $payload, string $ip = '10.0.0.1'): array
{
    global $now;
    $payload['device'] = ($payload['device'] ?? []) + $d->devJson();
    $payload['ts'] = $now;
    $p = json_encode($payload);
    return call('POST', $path, ['p' => $p, 's' => $d->sig("mmcc v1 req\n" . $path . "\n" . $p)], null, $ip);
}
function login(Dev $d): array
{
    [$st, $c] = call('POST', '/v1/auth/challenge', ['device' => $d->id]);
    if ($st !== 200) {
        return [$st, $c];
    }
    [$st, $t] = call('POST', '/v1/auth/token', ['device' => $d->id, 'challenge' => $c['challenge'], 'sig' => $d->sig("mmcc v1 auth\n" . $c['challenge'] . "\n" . $d->id)]);
    if ($st === 200) {
        $d->token = $t['token'];
    }
    return [$st, $t];
}
$seqs = [];
function packet(Dev $d, string $group, string $kind = 'changes', $to = null, int $epoch = 1, ?int $seq = null, ?string $id = null): string
{
    global $seqs, $now;
    $seq ??= ($seqs[$d->id] = ($seqs[$d->id] ?? 0) + 1);
    $h = json_encode(['v' => 1, 'kind' => $kind, 'group' => $group, 'epoch' => $epoch, 'sender' => $d->id, 'seq' => $seq,
        'id' => $id ?? bin2hex(random_bytes(16)), 'to' => $to, 'created' => $now]);
    $n = App::b64u(random_bytes(12));
    $c = App::b64u(random_bytes(200));
    return json_encode(['h' => $h, 'n' => $n, 'c' => $c, 's' => $d->sig("mmcc v1 packet\n$h\n$n\n$c")]);
}

// ---- ping, 404
[$st, $r] = call('GET', '/v1/ping');
check($st === 200 && $r['ok'] === true, 'ping');
check(call('GET', '/nothing')[0] === 404, 'outside /v1/ is 404');
check(call('GET', '/v1/devices')[0] === 401, 'no token is 401');

// ---- create group
$a = new Dev();
$group = bin2hex(random_bytes(16));
$kdf = ['alg' => 'pbkdf2-sha256', 'iter' => 600000, 'salt' => App::b64u(random_bytes(16))];
[$st, $r] = signed($a, '/v1/groups', ['group' => $group, 'kdf' => $kdf, 'device' => ['name' => 'QUJD']]);
check($st === 200 && $r['epoch'] === 1, 'create group ' . json_encode($r));
check(signed($a, '/v1/groups', ['group' => $group, 'kdf' => $kdf])[0] === 409, 'create twice is 409');

// bad signature
$p = json_encode(['group' => bin2hex(random_bytes(16)), 'kdf' => $kdf, 'device' => (new Dev())->devJson(), 'ts' => $now]);
check(call('POST', '/v1/groups', ['p' => $p, 's' => $a->sig('wrong')])[0] === 401, 'bad request signature');
// stale ts
$d0 = new Dev();
$p = json_encode(['group' => bin2hex(random_bytes(16)), 'kdf' => $kdf, 'device' => $d0->devJson(), 'ts' => $now - 600000]);
check(call('POST', '/v1/groups', ['p' => $p, 's' => $d0->sig("mmcc v1 req\n/v1/groups\n$p")])[0] === 400, 'stale ts');
// device id must match key
$p = json_encode(['group' => bin2hex(random_bytes(16)), 'kdf' => $kdf, 'device' => ['id' => str_repeat('a', 32)] + $d0->devJson(), 'ts' => $now]);
$pp = json_decode($p, true); $pp['device']['id'] = str_repeat('a', 32); $p = json_encode($pp);
check(call('POST', '/v1/groups', ['p' => $p, 's' => $d0->sig("mmcc v1 req\n/v1/groups\n$p")])[0] === 400, 'device id mismatch');

// ---- auth
[$st, $r] = login($a);
check($st === 200 && strlen($r['token']) > 20, 'login');
[$st, $c] = call('POST', '/v1/auth/challenge', ['device' => $a->id]);
check(call('POST', '/v1/auth/token', ['device' => $a->id, 'challenge' => $c['challenge'], 'sig' => $a->sig('nope')])[0] === 401, 'bad auth sig');
check(call('POST', '/v1/auth/token', ['device' => $a->id, 'challenge' => $c['challenge'], 'sig' => $a->sig("mmcc v1 auth\n" . $c['challenge'] . "\n" . $a->id)])[0] === 401, 'challenge is single use');
[$st, $r] = call('GET', '/v1/groups/self', null, $a);
check($st === 200 && $r['kdf'] == $kdf && $r['group'] === $group, 'groups/self');

// ---- pairing B (writer) and V (view-only)
function pair(Dev $approver, Dev $new, bool $viewOnly, string $group): void
{
    $code = 'ABCD' . random_int(1000, 9999);
    [$st, $r] = call('POST', '/v1/pairing', ['code_hash' => hash('sha256', $code), 'view_only' => $viewOnly], $approver);
    check($st === 200, 'pairing start');
    $pid = $r['pairing'];
    [$st, $j] = signed($new, '/v1/pairing/join', ['code_hash' => hash('sha256', $code)]);
    check($st === 200 && $j['pairing'] === $pid && $j['approver']['id'] === $approver->id && $j['view_only'] === $viewOnly, 'join');
    [$st, $s] = signed($new, "/v1/pairing/$pid/status", []);
    check($st === 200 && $s['status'] === 'pending', 'status pending');
    check(login($new)[0] === 403, 'pending device cannot log in');
    [$st, $g] = call('GET', "/v1/pairing/$pid", null, $approver);
    check($st === 200 && $g['device']['id'] === $new->id, 'approver sees joined device');
    $badApproval = $approver->sig("mmcc v1 approve\n$group\n{$new->id}\n" . ($viewOnly ? '0' : '1'));
    check(call('POST', "/v1/pairing/$pid/approve", ['wrapped' => ['n' => 'AAAAAAAAAAAAAAAA', 'c' => 'AAAA'], 'approval' => $badApproval], $approver)[0] === 400, 'approval must sign view-only flag');
    $approval = $approver->sig("mmcc v1 approve\n$group\n{$new->id}\n" . ($viewOnly ? '1' : '0'));
    [$st, $r] = call('POST', "/v1/pairing/$pid/approve", ['wrapped' => ['n' => 'AAAAAAAAAAAAAAAA', 'c' => 'BBBB'], 'approval' => $approval], $approver);
    check($st === 200, 'approve');
    [$st, $s] = signed($new, "/v1/pairing/$pid/status", []);
    check($s['status'] === 'approved', 'status approved');
    check(login($new)[0] === 200, 'approved device logs in');
    [$st, $g] = call('GET', "/v1/pairing/$pid", null, $new);
    check($st === 200 && $g['wrapped']['c'] === 'BBBB', 'new device reads wrapped key');
    check(signed($new, '/v1/pairing/join', ['code_hash' => hash('sha256', $code)])[0] === 404, 'code is single use');
}
$b = new Dev();
pair($a, $b, false, $group);
$v = new Dev();
pair($a, $v, true, $group);

[$st, $r] = call('GET', '/v1/devices', null, $b);
check($st === 200 && count($r['devices']) === 3, 'devices list');
$byId = array_column($r['devices'], 'needs_resync', 'id');
check($byId[$b->id] === true && $byId[$a->id] === false, 'new devices wait for a snapshot');
check(call('GET', '/v1/server')[1]['device_kind'] === true, 'server info says devices can report their kind');
check(call('POST', '/v1/pairing', ['code_hash' => hash('sha256', 'x')], $v)[0] === 403, 'view-only cannot start pairing');

// join rate limit: 5 failures per IP / 10 min
$x = new Dev();
$codes = [];
for ($i = 0; $i < 5; $i++) {
    $codes[] = signed($x, '/v1/pairing/join', ['code_hash' => hash('sha256', "bad$i")], '10.9.9.9')[0];
}
check($codes === [404, 404, 404, 404, 404], 'failed joins 404');
check(signed($x, '/v1/pairing/join', ['code_hash' => hash('sha256', 'bad6')], '10.9.9.9')[0] === 429, 'join rate limit');

// ---- packets
[$st, $r] = call('POST', '/v1/packets', packet($a, $group), $a);
check($st === 200 && $r['recipients'] === 2, 'upload to all ' . json_encode($r));
$pid1 = $r['pid'];
[$st, $r] = call('POST', '/v1/packets', packet($a, $group, 'thumb', [$b->id]), $a);
check($st === 200 && $r['recipients'] === 1, 'upload to one');
check(call('POST', '/v1/packets', packet($v, $group), $v)[0] === 403, 'view-only cannot upload');
check(call('POST', '/v1/packets', packet($b, $group, 'changes', null, 2), $b)[0] === 409, 'wrong epoch');
check(call('POST', '/v1/packets', packet($a, $group, 'bogus'), $a)[0] === 400, 'bad kind');
$forged = json_decode(packet($a, $group), true);
$forged['c'] = App::b64u(random_bytes(10));
check(call('POST', '/v1/packets', json_encode($forged), $a)[0] === 400, 'bad packet signature');
check(call('POST', '/v1/packets', packet($a, $group), $b)[0] === 403, 'sender must be the token device');
$dupId = bin2hex(random_bytes(16));
$pk = packet($b, $group, 'changes', null, 1, 50, $dupId);
check(call('POST', '/v1/packets', $pk, $b)[0] === 200, 'upload b');
[$st, $r] = call('POST', '/v1/packets', $pk, $b);
check($st === 200 && $r['duplicate'] === true, 'retry is idempotent');
check(call('POST', '/v1/packets', packet($b, $group, 'changes', null, 1, 50), $b)[0] === 409, 'seq reuse refused');

[$st, $r] = call('GET', '/v1/packets?kinds=changes,snapshot', null, $b);
check($st === 200 && count($r['packets']) === 1 && $r['packets'][0]['pid'] === $pid1, 'b fetch changes');
check(is_string($r['packets'][0]['env']['h']), 'env returned as object');
[$st, $r] = call('GET', '/v1/packets', null, $b);
check(count($r['packets']) === 2, 'b fetch all kinds');
[$st, $r] = call('GET', '/v1/packets?limit=1', null, $v);
check(count($r['packets']) === 1 && $r['more'] === true, 'v fetch limit/more');
[$st, $r] = call('POST', '/v1/packets/skip', ['kinds' => ['thumb', 'picture']], $b);
check($st === 200 && $r['skipped'] === 1, 'skip thumbs');
[$st, $r] = call('POST', '/v1/packets/ack', ['pids' => [$pid1]], $b);
check($r['acked'] === 1, 'b ack');
check((int) $db->query("SELECT COUNT(*) FROM packets WHERE pid = $pid1")->fetchColumn() === 1, 'kept until all ack');
call('POST', '/v1/packets/ack', ['pids' => [$pid1]], $v);
check((int) $db->query("SELECT COUNT(*) FROM packets WHERE pid = $pid1")->fetchColumn() === 0, 'deleted after all ack');

// ---- backup
$tok = App::b64u(random_bytes(32));
check(call('PUT', '/v1/backup', ['token_hash' => hash('sha256', $tok), 'blob' => App::b64u(random_bytes(100))], $v)[0] === 403, 'view-only cannot back up');
$blob = App::b64u(random_bytes(100));
check(call('PUT', '/v1/backup', ['token_hash' => hash('sha256', $tok), 'blob' => $blob], $a)[0] === 200, 'backup put');
$stored = $db->query("SELECT blob_enc FROM backups")->fetchColumn();
check(!str_contains($stored, $blob), 'backup encrypted at rest');
[$st, $r] = call('POST', '/v1/backup/fetch', ['group' => $group, 'token' => $tok], null, '10.1.1.1');
check($st === 200 && $r['blob'] === $blob && $r['kdf'] == $kdf, 'backup fetch');
check(call('POST', '/v1/backup/fetch', ['group' => $group, 'token' => 'wrongtoken'], null, '10.1.1.1')[0] === 404, 'backup wrong token');
for ($i = 0; $i < 3; $i++) {
    call('POST', '/v1/backup/fetch', ['group' => $group, 'token' => 'x'], null, '10.1.1.1');
}
check(call('POST', '/v1/backup/fetch', ['group' => $group, 'token' => $tok], null, '10.1.1.1')[0] === 429, 'backup fetch rate limit');

// ---- revoke and epoch
check(call('POST', "/v1/devices/{$a->id}/revoke", null, $v)[0] === 403, 'view-only cannot revoke others');
[$st, $r] = call('POST', "/v1/devices/{$v->id}/revoke", null, $a);
check($st === 200, 'revoke');
check(call('GET', '/v1/devices', null, $v)[0] === 401, 'revoked token dead');
check(login($v)[0] === 403, 'revoked cannot log in');
check(call('POST', '/v1/groups/epoch', ['epoch' => 3], $a)[0] === 409, 'epoch must be +1');
check(call('POST', '/v1/groups/epoch', ['epoch' => 2], $a)[0] === 200, 'epoch bump');
[$st, $r] = call('POST', '/v1/packets', packet($a, $group, 'rekey', [$b->id], 2), $a);
check($st === 200 && $r['recipients'] === 1, 'rekey packet');
check(call('POST', '/v1/packets', packet($a, $group, 'changes', null, 1), $a)[0] === 409, 'old epoch refused');

// ---- expiry: undelivered packet older than 60 days sets resync
[$st, $r] = call('POST', '/v1/packets', packet($a, $group, 'changes', null, 2), $a);
$later = $now + 61 * 86400000;
[$st, $r] = call('POST', '/v1/cron', null, null, '10.0.0.1', $later, ['x-cron-key' => 'cronsecret']);
check($st === 200 && $r['packets'] >= 1, 'cron expires packets ' . json_encode($r));
check(call('POST', '/v1/cron', null, null, '10.0.0.1', $later, ['x-cron-key' => 'wrong'])[0] === 403, 'cron key');
check(call('POST', '/v1/cron?key=cronsecret', null, null, '10.0.0.1', $later)[0] === 403, 'cron key not taken from the URL (PHP-19)');
login($b);
login($a);
// tokens expired at $later? token was issued at $now; fetch at $now still OK
[$st, $r] = call('GET', '/v1/packets', null, $b);
check($st === 200 && $r['resync'] === true && count($r['packets']) === 0, 'resync flag after expiry');
call('POST', '/v1/devices/self/resynced', null, $b);
[$st, $r] = call('GET', '/v1/packets', null, $b);
check($r['resync'] === false, 'resync cleared');

// ---- pairing cancel and expiry
$code = 'ZZZZ2345';
[$st, $r] = call('POST', '/v1/pairing', ['code_hash' => hash('sha256', $code)], $a); check($st === 200, 'pairing start 2 ' . json_encode($r));
$n = new Dev();
signed($n, '/v1/pairing/join', ['code_hash' => hash('sha256', $code)], '10.0.0.7');
call('POST', "/v1/pairing/{$r['pairing']}/cancel", null, $a);
[$st, $s] = signed($n, "/v1/pairing/{$r['pairing']}/status", []);
check($s['status'] === 'cancelled', 'cancelled status');
check((int) $db->query("SELECT COUNT(*) FROM devices WHERE id = '{$n->id}'")->fetchColumn() === 0, 'cancel removes pending device');

// rename
check(call('PUT', '/v1/devices/self', ['name' => 'bmV3bmFtZQ'], $b)[0] === 200, 'rename');

// ---- operator purge: empties the group's mailbox, keeps the pairing, asks for a fresh full copy
call('POST', '/v1/packets', null, $a);   // (harmless)
[$st, $r] = call('GET', '/v1/devices', null, $a);
$gid = (string) $db->query("SELECT group_id FROM devices WHERE id = '{$a->id}'")->fetchColumn();
$aResyncBefore = (int) $db->query("SELECT needs_resync FROM devices WHERE id = '{$a->id}'")->fetchColumn() === 1;
$aSinceBefore = $db->query("SELECT resync_since FROM devices WHERE id = '{$a->id}'")->fetchColumn();
$devBefore = (int) $db->query("SELECT COUNT(*) FROM devices WHERE group_id = '$gid'")->fetchColumn();
check(call('POST', '/v1/admin/purge', ['group_prefix' => substr($gid, 0, 8)], null, '10.0.0.1', null, ['x-cron-key' => 'wrong'])[0] === 403, 'purge needs the cron key');
[$st, $r] = call('POST', '/v1/admin/purge', ['group_prefix' => substr($gid, 0, 8), 'resync' => 'joined'], null, '10.0.0.1', null, ['x-cron-key' => 'cronsecret']);
check($st === 200 && $r['group'] === $gid, 'purge ' . json_encode($r));
check((int) $db->query("SELECT COUNT(*) FROM packets WHERE group_id = '$gid'")->fetchColumn() === 0, 'purge empties packets');
check((int) $db->query("SELECT COUNT(*) FROM devices WHERE group_id = '$gid'")->fetchColumn() === $devBefore, 'purge keeps devices');
[$st, $r] = call('GET', '/v1/devices', null, $a);
$rows = array_column($r['devices'], null, 'id');
check($rows[$b->id]['needs_resync'] === true && is_int($rows[$b->id]['resync_since']), 'joined device waits for a full copy');
check($rows[$a->id]['needs_resync'] === $aResyncBefore && (string) $rows[$a->id]['resync_since'] === (string) $aSinceBefore, 'creator untouched');

// ---- tokens last 12 hours
[$st, $r] = login($a);
check($st === 200 && $r['expires'] === $now + 12 * 3600000, 'token expires after 12 hours ' . json_encode($r));
check(call('GET', '/v1/groups/self', null, $a, '10.0.0.1', $now + 3600001)[0] === 200, 'token still good after one hour');
check(call('GET', '/v1/groups/self', null, $a, '10.0.0.1', $now + 12 * 3600000 + 1)[0] === 401, 'token ends after 12 hours');

// ---- no per-IP row for requests with an accepted token; still one for open routes and refused tokens
$ip = '10.77.0.1';
$ipRows = fn(): int => (int) $db->query("SELECT COALESCE(SUM(count), 0) FROM rate_limits WHERE k = 'ip:$ip'")->fetchColumn();
call('GET', '/v1/devices', null, $a, $ip);
call('GET', '/v1/packets?peek=1', null, $a, $ip);
check($ipRows() === 0, 'token requests write no per-IP row');
call('GET', '/v1/ping', null, null, $ip);
check($ipRows() === 1, 'open routes count per IP');
$bad = new Dev();
$bad->token = str_repeat('x', 30);
check(call('GET', '/v1/devices', null, $bad, $ip)[0] === 401 && $ipRows() === 2, 'a refused token counts per IP');
check(call('GET', '/v1/devices', null, null, $ip)[0] === 401 && $ipRows() === 3, 'a missing token counts per IP');

// ---- rate limit: one statement, same rule (max per window, then a new window)
$rl = new ReflectionMethod(App::class, 'rateLimit');
$rl->setAccessible(true);
$key = 'test:' . bin2hex(random_bytes(4));
$tries = function (int $n, int $at) use ($rl, $key, $db, $config): array {
    $out = [];
    for ($i = 0; $i < $n; $i++) {
        try {
            $rl->invoke(new App($db, $config, $at), $key, 3, 60000);
            $out[] = 'ok';
        } catch (\MmCloud\HttpError $e) {
            $out[] = $e->status;
        }
    }
    return $out;
};
check($tries(5, $now) === ['ok', 'ok', 'ok', 429, 429], 'rate limit allows 3 then 429');
check($tries(1, $now + 59999) === [429], 'rate limit holds for the window');
check($tries(4, $now + 60000) === ['ok', 'ok', 'ok', 429], 'a new window starts after windowMs');
check((int) $db->query("SELECT count FROM rate_limits WHERE k = '$key'")->fetchColumn() === 3, 'count stops at the limit');

// ---- last_seen written at most every 5 minutes
$seen = fn(): int => (int) $db->query("SELECT last_seen FROM devices WHERE id = '{$a->id}'")->fetchColumn();
$db->exec("UPDATE devices SET last_seen = NULL WHERE id = '{$a->id}'");
call('GET', '/v1/groups/self', null, $a, '10.0.0.1', $now + 1000);
check($seen() === $now + 1000, 'last_seen written');
call('GET', '/v1/groups/self', null, $a, '10.0.0.1', $now + 1000 + 299000);
check($seen() === $now + 1000, 'last_seen not written again within 5 minutes');
call('GET', '/v1/groups/self', null, $a, '10.0.0.1', $now + 1000 + 301000);
check($seen() === $now + 302000, 'last_seen written after 5 minutes');

// ---- peek and devices rev
[$st, $r] = call('GET', '/v1/devices', null, $a);
$rev = $r['rev'] ?? '';
check($st === 200 && preg_match('/^[0-9a-f]{64}$/D', $rev) === 1, 'devices rev ' . json_encode($rev));
[$st, $pk] = call('GET', '/v1/packets?peek=1', null, $a);
check($st === 200 && $pk['packets'] === [] && $pk['more'] === false && $pk['devices_rev'] === $rev, 'peek empty ' . json_encode($pk));
[$st, $up] = call('POST', '/v1/packets', packet($b, $group, 'thumb', [$a->id], 2), $b);
check($st === 200 && $up['recipients'] === 1, 'thumb to a');
check(call('GET', '/v1/packets?peek=1', null, $a)[1]['more'] === true, 'peek sees the thumb');
check(call('GET', '/v1/packets?peek=1&kinds=changes,rekey', null, $a)[1]['more'] === false, 'peek honours kinds');
check(count(call('GET', '/v1/packets?peek=1&kinds=thumb', null, $a)[1]['packets']) === 0, 'peek sends no envelopes');
check(call('GET', '/v1/packets?peek=true&kinds=nope', null, $a)[1]['error'] === 'bad_kinds', 'peek checks kinds');
call('POST', '/v1/packets/ack', ['pids' => [$up['pid']]], $a);
check(call('GET', '/v1/packets?peek=1', null, $a)[1]['more'] === false, 'peek after ack');
call('GET', '/v1/devices', null, $a, '10.0.0.1', $now + 2000000);
check(call('GET', '/v1/devices', null, $a, '10.0.0.1', $now + 2000000)[1]['rev'] === $rev, 'rev ignores last_seen');
call('PUT', '/v1/devices/self', ['name' => 'cmV2'], $b);
$rev2 = call('GET', '/v1/devices', null, $a)[1]['rev'];
check($rev2 !== $rev && call('GET', '/v1/packets?peek=1', null, $a)[1]['devices_rev'] === $rev2, 'rename changes rev');

// ---- device kind (PUT /v1/devices/self/kind): any approved device, view-only too
$v = new Dev(); // the first view-only device was revoked above
pair($a, $v, true, $group);
$revK = call('GET', '/v1/devices', null, $a)[1]['rev'];
$kinds = fn(): array => array_column(call('GET', '/v1/devices', null, $a)[1]['devices'], null, 'id');
check($kinds()[$v->id]['kind'] === null && $kinds()[$v->id]['holds_all'] === null, 'no kind reported yet');
check(call('PUT', '/v1/devices/self/kind', ['kind' => 'ereader', 'holds_all' => false], $v) === [200, ['ok' => true]], 'view-only reports its kind');
check(call('PUT', '/v1/devices/self/kind', ['kind' => 'desktop', 'holds_all' => true], $b)[0] === 200, 'writer reports its kind');
$k = $kinds();
check($k[$v->id]['kind'] === 'ereader' && $k[$v->id]['holds_all'] === false && $k[$b->id]['kind'] === 'desktop'
    && $k[$b->id]['holds_all'] === true && $k[$a->id]['kind'] === null, 'kinds listed ' . json_encode($k[$v->id]));
$rev3 = call('GET', '/v1/devices', null, $a)[1]['rev'];
check($rev3 !== $revK, 'kind changes rev');
foreach ([['kind' => 'tablet', 'holds_all' => true], ['holds_all' => true], ['kind' => 'desktop'], ['kind' => 'desktop', 'holds_all' => 1],
          ['kind' => 'desktop', 'holds_all' => 'true'], ['kind' => null, 'holds_all' => true]] as $bad) {
    [$st, $e] = call('PUT', '/v1/devices/self/kind', $bad, $b);
    check($st === 400 && $e['error'] === 'bad_field', 'bad kind body ' . json_encode($bad) . ' ' . json_encode($e));
}
check(call('GET', '/v1/devices', null, $a)[1]['rev'] === $rev3, 'refused kind changes nothing');
check(call('PUT', '/v1/devices/self/kind', ['kind' => 'desktop', 'holds_all' => true])[0] === 401, 'kind needs a token');

// ---- fetch order: oldest first across kinds, limit stops early
$pids = [];
foreach (['picture', 'changes', 'picture', 'thumb', 'changes'] as $k) {
    $pids[] = call('POST', '/v1/packets', packet($a, $group, $k, [$b->id], 2), $a)[1]['pid'];
}
[$st, $r] = call('GET', '/v1/packets?kinds=changes,thumb&limit=2', null, $b);
check(array_column($r['packets'], 'pid') === [$pids[1], $pids[3]] && $r['more'] === true, 'fetch by kind in pid order');
[$st, $r] = call('GET', '/v1/packets?limit=50', null, $b);
check(array_column($r['packets'], 'pid') === $pids && $r['more'] === false, 'fetch all in pid order');
check(call('POST', '/v1/packets/skip', ['kinds' => ['picture']], $b)[1]['skipped'] === 2, 'skip pictures');
call('POST', '/v1/packets/ack', ['pids' => $pids], $b);

// ---- review fixes (Dec 22, 2026)
$pfx = getenv('MMCC_TEST_PREFIX') ?: '';
// PHP-5: only a duplicate key is "code_in_use"; any other database error is the server's (500, logged)
$db->exec("RENAME TABLE `{$pfx}pairings` TO `{$pfx}pairings_off`");
$thrown = null;
try {
    call('POST', '/v1/pairing', ['code_hash' => hash('sha256', 'X' . random_int(1, 1 << 30))], $a);
} catch (Throwable $e) {
    $thrown = $e;
}
$db->exec("RENAME TABLE `{$pfx}pairings_off` TO `{$pfx}pairings`");
check($thrown instanceof PDOException && !$db->inTransaction(), 'a database error in pairing start is not reported as code_in_use');

// PHP-2: at most 8 MB of envelopes per fetch answer (always at least one), the rest with "more"
$bigPids = [];
for ($i = 0; $i < 3; $i++) {
    $seq = ($seqs[$a->id] = ($seqs[$a->id] ?? 0) + 1);
    $h = json_encode(['v' => 1, 'kind' => 'snapshot', 'group' => $group, 'epoch' => 2, 'sender' => $a->id, 'seq' => $seq,
        'id' => bin2hex(random_bytes(16)), 'to' => [$b->id], 'created' => $now]);
    $n = App::b64u(random_bytes(12));
    $c = App::b64u(random_bytes(3 * 1024 * 1024));
    [$st, $r] = call('POST', '/v1/packets', json_encode(['h' => $h, 'n' => $n, 'c' => $c, 's' => $a->sig("mmcc v1 packet\n$h\n$n\n$c")]), $a);
    check($st === 200, 'upload a 4 MB snapshot part ' . json_encode($r));
    $bigPids[] = $r['pid'] ?? null;
}
[$st, $r] = call('GET', '/v1/packets?kinds=snapshot&limit=100', null, $b);
check($st === 200 && array_column($r['packets'], 'pid') === [$bigPids[0]] && $r['more'] === true, 'one 4 MB envelope per answer when two pass 8 MB');
call('POST', '/v1/packets/ack', ['pids' => $bigPids], $b);

// G12 / WRK-2: a challenge for an unknown device writes no rate-limit row
$unknown = bin2hex(random_bytes(16));
check(call('POST', '/v1/auth/challenge', ['device' => $unknown])[0] === 403, 'challenge for an unknown device');
check((int) $db->query("SELECT COUNT(*) FROM rate_limits WHERE k LIKE 'chal:$unknown%'")->fetchColumn() === 0, 'no rate-limit row for an unknown device');
check((int) $db->query("SELECT COUNT(*) FROM rate_limits WHERE k LIKE 'chal:{$a->id}:%'")->fetchColumn() === 1, 'challenges counted per device and address');
// WRK-9: cleanup removes pending rows whose pairing is gone
$db->prepare("INSERT INTO devices (id, group_id, sign_pub, dh_pub, status, view_only, created) VALUES (?, ?, 'x', 'x', 'pending', 0, ?)")
    ->execute([$stray = bin2hex(random_bytes(16)), $group, $now]);
call('POST', '/v1/cron', null, null, '10.0.0.1', null, ['x-cron-key' => 'cronsecret']);
check($db->query("SELECT COUNT(*) FROM devices WHERE id = '$stray'")->fetchColumn() == 0, 'cleanup removes a pending row without an open pairing');
// G12: max_groups and max_total_bytes from the config
$cfgFull = $config + ['max_groups' => 1];
$d9 = new Dev();
$p9 = json_encode(['group' => bin2hex(random_bytes(16)), 'kdf' => $kdf, 'device' => $d9->devJson(), 'ts' => $now]);
[$st, $r] = (new App($db, $cfgFull, $now))->handle('POST', '/v1/groups', json_encode(['p' => $p9, 's' => $d9->sig("mmcc v1 req\n/v1/groups\n$p9")]), [], '10.9.9.9');
check($st === 507 && $r['error'] === 'server_full', 'config max_groups ' . json_encode($r));
// the storage total is cached in the usage file
$usage = sys_get_temp_dir() . '/mmcc-test-usage-' . bin2hex(random_bytes(4));
file_put_contents($usage, json_encode(['bytes' => 10 ** 12, 'at' => $now]));
$cfgCache = $config + ['usage_cache' => $usage, 'max_total_bytes' => 10 ** 13, 'max_groups' => 10 ** 6];
[$st, $r] = (new App($db, $cfgCache, $now + 1000))->handle('POST', '/v1/groups', json_encode(['p' => $p9, 's' => $d9->sig("mmcc v1 req\n/v1/groups\n$p9")]), [], '10.9.9.9');
check($st === 200, 'a cached total under the limit lets a group in ' . json_encode($r));
$cfgCache['max_total_bytes'] = 10 ** 12;
$d10 = new Dev();
$p10 = json_encode(['group' => bin2hex(random_bytes(16)), 'kdf' => $kdf, 'device' => $d10->devJson(), 'ts' => $now]);
[$st, $r] = (new App($db, $cfgCache, $now + 2000))->handle('POST', '/v1/groups', json_encode(['p' => $p10, 's' => $d10->sig("mmcc v1 req\n/v1/groups\n$p10")]), [], '10.9.9.9');
$measured = json_decode((string) file_get_contents($usage), true);
check($st === 200 && $measured['bytes'] < 10 ** 12 && $measured['at'] === $now + 2000, 'near the limit the total is measured again ' . json_encode($measured));
unlink($usage);

// PHP-18: state files (migration stamp, storage total) next to the config, not in a shared temp folder
$cfgDir = sys_get_temp_dir() . '/mmcc-test-cfg-' . bin2hex(random_bytes(4));
mkdir($cfgDir);
putenv("MMCC_CONFIG=$cfgDir/config.php");
require_once dirname(__DIR__) . '/src/bootstrap.php';
check(MmCloud\stateDir() === $cfgDir && str_starts_with(MmCloud\migrationStamp(['dsn' => 'x']), "$cfgDir/.mmcc-migrated-"), 'stamp next to the config: ' . MmCloud\migrationStamp(['dsn' => 'x']));
chmod($cfgDir, 0555);
if (posix_geteuid() !== 0) { // root writes anywhere
    check(MmCloud\stateDir() === rtrim(sys_get_temp_dir(), '/'), 'an unwritable config folder: the temp folder');
}
chmod($cfgDir, 0755);
rmdir($cfgDir);
putenv('MMCC_CONFIG');
check(MmCloud\ipInList('10.1.2.3', ['10.0.0.0/8']) && MmCloud\ipInList('2001:db8::5', ['2001:db8::/32']) && !MmCloud\ipInList('11.0.0.1', ['10.0.0.0/8'])
    && MmCloud\ipInList('192.168.1.7', ['192.168.1.7']) && !MmCloud\ipInList('10.0.0.1', ['::/0']) && MmCloud\ipInList('10.255.0.1', ['10.0.0.0/9']) === false,
    'trusted_proxies ranges (PHP-8)');

// ---- held changes (Dec 23, 2026): signed key-exchange keys (dh_sig, PROTOCOL.md §6) and pwp2 (§11.2)
$hv = json_decode((string) file_get_contents(dirname(__DIR__) . '/testvectors/held-v2.json'), true);
$dv = $hv['dh_sig'];
check(App::deviceIdOf($dv['sign_pub']) === $dv['id'], 'vector: device id');
check(App::dhSigText($dv['group'], $dv['id'], $dv['dh_pub']) === $dv['message'], 'vector: dh-key text');
check(App::dhSigOk($dv['group'], $dv['id'], $dv['sign_pub'], $dv['dh_pub'], $dv['dh_sig']), 'vector: dh_sig verifies');
check(!App::dhSigOk(str_repeat('0', 32), $dv['id'], $dv['sign_pub'], $dv['dh_pub'], $dv['dh_sig']), 'vector: another group fails');
check(!App::dhSigOk($dv['group'], $dv['id'], $dv['sign_pub'], (new Dev())->dhPub, $dv['dh_sig']), 'vector: another dh_pub fails');
check(!App::dhSigOk($dv['group'], $dv['id'], $dv['sign_pub'], $dv['dh_pub'], 'AAAA') && !App::dhSigOk($dv['group'], $dv['id'], $dv['sign_pub'], $dv['dh_pub'], 'A'),
    'vector: a signature that is no DER (or no base64) fails without an error');
$pv = $hv['pwp2'];
$pwKey = static fn(string $ikm, string $info): string => hash_hkdf('sha256', $ikm, 32, $info, '');
check(App::b64u(hash_hmac('sha256', $pv['h'], $pwKey(hex2bin($pv['pk_hex']) . hex2bin($pv['gk_hex']), $pv['info']), true)) === $pv['pwp2'], 'vector: pwp2');
check(App::b64u(hash_hmac('sha256', $pv['h'], $pwKey(hex2bin($pv['pk_hex']), 'mmcc v1 move-pw'), true)) === $pv['pwp_v1'], 'vector: pwp (v1, removed; kept as the history of §11.2)');
// The vector's device (its private key as SEC1 DER), creating the vector's group with the vector's dh_sig.
$vd = new Dev();
$spkiBin = App::unb64u($dv['sign_pub']);
$sec1 = "\x30\x77\x02\x01\x01\x04\x20" . hex2bin($dv['sign_priv_hex']) . "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00" . substr($spkiBin, -65);
$vd->sign = openssl_pkey_get_private("-----BEGIN EC PRIVATE KEY-----\n" . chunk_split(base64_encode($sec1), 64, "\n") . "-----END EC PRIVATE KEY-----\n");
$vd->signPub = $dv['sign_pub'];
$vd->dhPub = $dv['dh_pub'];
$vd->id = $dv['id'];
$dhSigOf = static fn(Dev $d, string $g): string => $d->sig(App::dhSigText($g, $d->id, $d->dhPub));
[$st, $r] = signed($vd, '/v1/groups', ['group' => $dv['group'], 'kdf' => $kdf, 'device' => ['dh_sig' => $dhSigOf(new Dev(), $dv['group'])]], '10.4.0.1');
check($st === 400 && $r['error'] === 'bad_signature', 'create: a dh_sig by another key ' . json_encode($r));
[$st, $r] = signed($vd, '/v1/groups', ['group' => $dv['group'], 'kdf' => $kdf, 'device' => ['dh_sig' => $dv['dh_sig']]], '10.4.0.1');
check($st === 200, 'create the vector group with the vector dh_sig ' . json_encode($r));
login($vd);
$vRow = fn(Dev $as, string $id) => array_column(call('GET', '/v1/devices', null, $as)[1]['devices'], null, 'id')[$id] ?? null;
check($vRow($vd, $vd->id)['dh_sig'] === $dv['dh_sig'], 'creator row keeps the dh_sig');
$fresh = $dhSigOf($vd, $dv['group']); // made by PHP's OpenSSL, checked the same way
check($fresh !== $dv['dh_sig'] && call('PUT', '/v1/devices/self/dh-sig', ['dh_sig' => $fresh], $vd) === [200, ['ok' => true]], 'PUT dh-sig: a fresh signature');
check($vRow($vd, $vd->id)['dh_sig'] === $fresh, 'PUT dh-sig stored');
// no write when unchanged: count UPDATEs of the devices table with a trigger
$db->exec('CREATE TABLE IF NOT EXISTS mmcc_upd_count (n INT NOT NULL)');
$db->exec('DELETE FROM mmcc_upd_count');
$db->exec('INSERT INTO mmcc_upd_count (n) VALUES (0)');
$db->exec("CREATE TRIGGER mmcc_upd_trg AFTER UPDATE ON `{$pfx}devices` FOR EACH ROW UPDATE mmcc_upd_count SET n = n + 1");
$updates = fn(): int => (int) $db->query('SELECT n FROM mmcc_upd_count')->fetchColumn();
call('PUT', '/v1/devices/self/dh-sig', ['dh_sig' => $fresh], $vd);
check($updates() === 0, 'PUT dh-sig with the same value writes nothing');
call('PUT', '/v1/devices/self/dh-sig', ['dh_sig' => $dv['dh_sig']], $vd);
check($updates() === 1 && $vRow($vd, $vd->id)['dh_sig'] === $dv['dh_sig'], 'a changed value is one write');
$db->exec('DROP TRIGGER mmcc_upd_trg');
$db->exec('DROP TABLE mmcc_upd_count');
// join and rotate keep the dh_sig; a bad one is refused
$jd = new Dev();
$code = 'VECT' . random_int(1000, 9999);
[, $pr] = call('POST', '/v1/pairing', ['code_hash' => hash('sha256', $code)], $vd);
[$st, $r] = signed($jd, '/v1/pairing/join', ['code_hash' => hash('sha256', $code), 'device' => ['dh_sig' => $dhSigOf($jd, $group)]], '10.4.0.2');
check($st === 400 && $r['error'] === 'bad_signature', 'join: a dh_sig for another group ' . json_encode($r));
[$st, $r] = signed($jd, '/v1/pairing/join', ['code_hash' => hash('sha256', $code), 'device' => ['dh_sig' => $dhSigOf($jd, $dv['group'])]], '10.4.0.2');
check($st === 200, 'join with a dh_sig ' . json_encode($r));
check((string) $db->query("SELECT dh_sig FROM devices WHERE id = '{$jd->id}' AND status = 'pending'")->fetchColumn() !== '', 'the pending row keeps the dh_sig');
call('POST', "/v1/pairing/{$pr['pairing']}/approve", ['wrapped' => ['n' => 'AAAAAAAAAAAAAAAA', 'c' => 'BBBB'],
    'approval' => $vd->sig("mmcc v1 approve\n{$dv['group']}\n{$jd->id}\n0")], $vd);
login($jd);
check(is_string($vRow($vd, $jd->id)['dh_sig'] ?? null), 'approved row listed with its dh_sig');
$jd2 = new Dev();
$rot = ['sign_pub' => $jd2->signPub, 'dh_pub' => $jd2->dhPub, 'name' => null,
    'approval' => $jd->sig("mmcc v1 approve\n{$dv['group']}\n{$jd2->id}\n0"), 'proof' => $jd2->sig("mmcc v1 rotate\n{$dv['group']}\n{$jd->id}\n{$jd2->id}")];
[$st, $r] = call('POST', '/v1/devices/rotate', $rot + ['dh_sig' => $dhSigOf($jd, $dv['group'])], $jd);
check($st === 400 && $r['error'] === 'bad_signature', 'rotate: a dh_sig by the old key ' . json_encode($r));
$sigJd2 = $dhSigOf($jd2, $dv['group']);
check(call('POST', '/v1/devices/rotate', $rot + ['dh_sig' => $sigJd2], $jd)[0] === 200, 'rotate with a dh_sig');
check($vRow($vd, $jd2->id)['dh_sig'] === $sigJd2 && is_string($vRow($vd, $jd->id)['dh_sig']), 'both rows keep their dh_sig');
$si = call('GET', '/v1/server')[1];
check($si['dh_sig'] === true && $si['move_pwp2'] === true, 'server info: dh_sig and move_pwp2');

// ---- migrations run once per stamp
$mdir = sys_get_temp_dir() . '/mmcc-test-migrations-' . bin2hex(random_bytes(4));
mkdir($mdir);
file_put_contents("$mdir/900_probe.sql", "CREATE TABLE IF NOT EXISTS mmcc_probe (x INT)");
$stamp = "$mdir/stamp";
$probe = fn(): int => (int) $db->query("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'mmcc_probe'")->fetchColumn();
$forget = function () use ($db): void {
    $db->exec('DROP TABLE IF EXISTS mmcc_probe');
    $db->exec("DELETE FROM schema_migrations WHERE name = '900_probe.sql'");
};
App::migrateOnce($db, $mdir, $stamp);
check($probe() === 1 && is_file($stamp), 'migrateOnce runs the migrations and writes the stamp');
$forget();
App::migrateOnce($db, $mdir, $stamp);
check($probe() === 0, 'with the stamp, the migration check is skipped');
unlink($stamp);
App::migrateOnce($db, $mdir, $stamp);
check($probe() === 1, 'without the stamp, migrations are checked again');
$forget();
unlink($stamp);
unlink("$mdir/900_probe.sql");
rmdir($mdir);

echo ($fails === 0 ? "OK" : "FAILED") . ": $checks checks, $fails failed\n";
exit($fails === 0 ? 0 : 1);

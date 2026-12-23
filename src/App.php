<?php
declare(strict_types=1);

namespace MmCloud;

use PDO;
use Throwable;

/** Error that maps to an HTTP status and a JSON error body. */
final class HttpError extends \Exception
{
    /** @param array $extra more fields for the JSON error body (move: "clashes") */
    public function __construct(public int $status, public string $err, string $message = '', public array $extra = [])
    {
        parent::__construct($message !== "" ? $message : $err);
    }
}

require_once __DIR__ . '/Move.php';

/** Cloud Connect blind relay. See PROTOCOL.md. */
final class App
{
    use Move;

    public const VERSION = '1.0.0';
    private const DAY = 86400000;
    private const RETENTION_MS = 60 * self::DAY;
    private const MAX_PACKET_BYTES = 5 * 1024 * 1024;
    private const GROUP_QUOTA_BYTES = 500 * 1024 * 1024;
    /** GET /v1/packets puts at most this many bytes of envelopes in one answer (and at least one envelope). */
    private const FETCH_MAX_BYTES = 8 * 1024 * 1024;
    private const KINDS = ['changes', 'snapshot', 'thumb', 'picture', 'rekey', 'request'];
    // a request for missing pictures or records (§3.4): small, and the one kind a view-only device may send
    private const MAX_REQUEST_BYTES = 64 * 1024;
    /**
     * Bearer token lifetime. Clients keep a token until shortly before it runs out, so a device signs in twice a day
     * instead of every hour. Revoking a device or a move still deletes its tokens at once.
     */
    private const TOKEN_MS = 12 * 3600000;
    /** last_seen is shown in the device list ("last seen"); writing it once in 5 minutes is plenty for that. */
    private const LAST_SEEN_EVERY_MS = 300000;
    /**
     * Routes that need no token. They keep the per-IP request brake; requests whose token is accepted skip it
     * (one InnoDB write per request, on a row every device of a household shares).
     */
    private const OPEN_ROUTES = '#^(GET (ping|server)|POST (cron|admin/purge|auth/(challenge|token)|groups|pairing/join'
        . '|pairing/[0-9a-f]{32}/status|backup/fetch|move/(prepare-in|activate-in|abandon-in|revert-out|lookup|commit-out)))$#D';

    private PDO $db;
    private array $config;
    private ?array $device = null; // authenticated device row
    private int $now;
    private string $ip;

    public function __construct(PDO $db, array $config, ?int $nowMs = null)
    {
        $this->db = $db;
        $this->config = $config;
        $this->now = $nowMs ?? (int) floor(microtime(true) * 1000);
    }

    // ---------------------------------------------------------------- entry

    /** @return array{0:int,1:array} status and JSON body */
    public function handle(string $method, string $uri, string $body, array $headers, string $ip): array
    {
        $this->ip = self::ipKey($ip);
        $this->device = null;
        try {
            $path = parse_url($uri, PHP_URL_PATH) ?: '/';
            $pos = strpos($path, '/v1/');
            if ($pos === false) {
                throw new HttpError(404, 'not_found');
            }
            $path = substr($path, $pos);
            parse_str((string) parse_url($uri, PHP_URL_QUERY), $query);
            $r = implode('/', array_slice(explode('/', trim($path, '/')), 1));
            if (preg_match(self::OPEN_ROUTES, $method . ' ' . $r) === 1) {
                $this->ipLimit();
            }
            return [200, $this->route($method, $path, $body, $query, $headers)];
        } catch (HttpError $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            return [$e->status, ['error' => $e->err, 'message' => $e->getMessage()] + $e->extra];
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e; // serve() logs it and answers 500
        }
    }

    /**
     * The key per-address limits count under: an IPv4 address as it is, an IPv6 address by its /64 (one household or
     * one host gets a whole /64, so per-address keys would let it spread over 2^64 of them).
     */
    public static function ipKey(string $ip): string
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return $ip;
        }
        if (strlen($bin) === 16) {
            if (substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                return (string) inet_ntop(substr($bin, 12)); // IPv4-mapped
            }
            return bin2hex(substr($bin, 0, 8)) . '::/64';
        }
        return (string) inet_ntop($bin);
    }

    /** Server-wide limits (config max_groups, max_total_bytes): defaults 200 groups and 5 GB of stored packets. */
    private function maxGroups(): int
    {
        $v = $this->config['max_groups'] ?? 200;
        return is_int($v) && $v > 0 ? $v : 200;
    }

    private function maxTotalBytes(): int
    {
        $v = $this->config['max_total_bytes'] ?? 5 * 1024 * 1024 * 1024;
        return is_int($v) && $v > 0 ? $v : 5 * 1024 * 1024 * 1024;
    }

    /**
     * Bytes of all stored packets on this server. Summing every packet is a full table scan, so the answer is kept
     * for a minute in a small file (config usage_cache, set by bootstrap.php next to the migration stamp) and measured
     * again at once when this upload could bring the server near its limit.
     */
    private function serverBytes(int $adding): int
    {
        $cache = (string) ($this->config['usage_cache'] ?? '');
        if ($cache !== '') {
            $c = json_decode((string) @file_get_contents($cache), true);
            if (is_array($c) && is_int($c['bytes'] ?? null) && is_int($c['at'] ?? null) && $this->now >= $c['at']
                && $this->now - $c['at'] < 60000 && $c['bytes'] + $adding <= 0.9 * $this->maxTotalBytes()) {
                return $c['bytes'];
            }
        }
        $bytes = (int) ($this->one('SELECT COALESCE(SUM(size), 0) AS s FROM packets')['s'] ?? 0);
        if ($cache !== '') {
            $tmp = $cache . '.' . bin2hex(random_bytes(4));
            if (@file_put_contents($tmp, json_encode(['bytes' => $bytes, 'at' => $this->now])) !== false && !@rename($tmp, $cache)) {
                @unlink($tmp);
            }
        }
        return $bytes;
    }

    /** 507 server_full when this server already holds max_groups groups or max_total_bytes of packets. */
    private function requireRoomForGroup(): void
    {
        $n = (int) ($this->one('SELECT COUNT(*) AS n FROM sync_groups')['n'] ?? 0);
        if ($n >= $this->maxGroups() || $this->serverBytes(0) >= $this->maxTotalBytes()) {
            throw new HttpError(507, 'server_full', 'this server takes no more groups');
        }
    }

    /** A duplicate-key error (SQLSTATE 23000, MySQL 1062); any other database error is the server's own failure. */
    private static function isDuplicate(\PDOException $e): bool
    {
        return (string) $e->getCode() === '23000' && (int) ($e->errorInfo[1] ?? 0) === 1062;
    }

    private function route(string $m, string $path, string $body, array $q, array $headers): array
    {
        $seg = explode('/', trim($path, '/')); // ["v1", ...]
        $r = implode('/', array_slice($seg, 1));
        $id = $seg[2] ?? '';

        if ($m === 'GET' && $r === 'ping') {
            return ['ok' => true, 'version' => self::VERSION, 'time' => $this->now];
        }
        if ($m === 'POST' && $r === 'cron') {
            $this->requireCronKey($q, $headers);
            return $this->cleanup();
        }
        if ($m === 'POST' && $r === 'admin/purge') {
            $this->requireCronKey($q, $headers);
            return $this->adminPurge($this->json($body));
        }
        if ($m === 'POST' && $r === 'auth/challenge') {
            return $this->authChallenge($this->json($body));
        }
        if ($m === 'POST' && $r === 'auth/token') {
            return $this->authToken($this->json($body));
        }
        if ($m === 'POST' && $r === 'groups') {
            return $this->createGroup($this->signed($path, $body));
        }
        if ($m === 'POST' && $r === 'pairing/join') {
            return $this->pairingJoin($this->signed($path, $body));
        }
        if ($m === 'POST' && preg_match('#^pairing/([0-9a-f]{32})/status$#', $r, $mm)) {
            return $this->pairingStatus($mm[1], $this->signed($path, $body));
        }
        if ($m === 'POST' && $r === 'backup/fetch') {
            return $this->backupFetch($this->json($body));
        }
        if ($m === 'GET' && $r === 'server') {
            return $this->serverInfo();
        }
        if ($m === 'POST' && $r === 'move/prepare-in') {
            return $this->movePrepareIn($this->json($body));
        }
        if ($m === 'POST' && $r === 'move/activate-in') {
            return $this->moveActivateIn($this->json($body));
        }
        if ($m === 'POST' && $r === 'move/abandon-in') {
            return $this->moveAbandonIn($this->json($body));
        }
        if ($m === 'POST' && $r === 'move/revert-out') {
            return $this->moveRevertOut($this->signed($path, $body));
        }
        if ($m === 'POST' && $r === 'move/lookup') {
            return $this->moveLookup($this->signed($path, $body));
        }
        if ($m === 'POST' && $r === 'move/commit-out' && ($repeat = $this->moveCommitRepeat($this->json($body))) !== null) {
            return $repeat;
        }

        $this->authenticate($headers);

        switch (true) {
            case $m === 'GET' && $r === 'groups/self':
                return $this->groupSelf();
            case $m === 'POST' && $r === 'groups/epoch':
                return $this->groupEpoch($this->json($body));
            case $m === 'POST' && $r === 'pairing':
                return $this->pairingStart($this->json($body));
            case $m === 'GET' && preg_match('#^pairing/([0-9a-f]{32})$#', $r, $mm) === 1:
                return $this->pairingGet($mm[1]);
            case $m === 'POST' && preg_match('#^pairing/([0-9a-f]{32})/approve$#', $r, $mm) === 1:
                return $this->pairingApprove($mm[1], $this->json($body));
            case $m === 'POST' && preg_match('#^pairing/([0-9a-f]{32})/cancel$#', $r, $mm) === 1:
                return $this->pairingCancel($mm[1]);
            case $m === 'GET' && $r === 'devices':
                return $this->devices();
            case $m === 'PUT' && $r === 'devices/self':
                return $this->deviceRename($this->json($body));
            case $m === 'POST' && $r === 'devices/self/resynced':
                return $this->deviceResynced();
            case $m === 'PUT' && $r === 'devices/self/kind':
                return $this->deviceKind($this->json($body));
            case $m === 'PUT' && $r === 'devices/self/dh-sig':
                return $this->deviceDhSig($this->json($body));
            case $m === 'POST' && preg_match('#^devices/([0-9a-f]{32})/revoke$#', $r, $mm) === 1:
                return $this->deviceRevoke($mm[1]);
            case $m === 'POST' && $r === 'packets':
                return $this->packetUpload($body);
            case $m === 'GET' && $r === 'packets':
                return $this->packetFetch($q);
            case $m === 'POST' && $r === 'packets/ack':
                return $this->packetAck($this->json($body));
            case $m === 'POST' && $r === 'packets/skip':
                return $this->packetSkip($this->json($body));
            case $m === 'PUT' && $r === 'backup':
                return $this->backupPut($this->json($body));
            case $m === 'DELETE' && $r === 'backup':
                return $this->backupDelete();
            case $m === 'POST' && $r === 'move/prepare-out':
                return $this->movePrepareOut($this->json($body));
            case $m === 'POST' && $r === 'move/commit-out':
                return $this->moveCommitOut($this->json($body));
            case $m === 'POST' && $r === 'move/abort-out':
                return $this->moveAbortOut($this->json($body));
            case $m === 'POST' && preg_match('#^devices/([0-9a-f]{32})/rotate-request$#', $r, $mm) === 1:
                return $this->rotateRequest($mm[1], $this->json($body));
            case $m === 'POST' && $r === 'devices/rotate':
                return $this->rotate($this->json($body));
        }
        throw new HttpError(404, 'not_found');
    }

    // ---------------------------------------------------------------- helpers

    private function json(string $body): array
    {
        $v = json_decode($body, true);
        if (!is_array($v)) {
            throw new HttpError(400, 'bad_json');
        }
        return $v;
    }

    private function str(array $a, string $k, string $pattern = '/^.{1,10000}$/s'): string
    {
        $v = $a[$k] ?? null;
        if (!is_string($v) || !preg_match($pattern, $v)) {
            throw new HttpError(400, 'bad_field', "bad or missing field: $k");
        }
        return $v;
    }

    private function int(array $a, string $k, int $min = 0, int $max = PHP_INT_MAX): int
    {
        $v = $a[$k] ?? null;
        if (!is_int($v) || $v < $min || $v > $max) {
            throw new HttpError(400, 'bad_field', "bad or missing field: $k");
        }
        return $v;
    }

    // D: "$" is the end of the string, not also before a final newline (the Workers server's JS patterns agree).
    private const HEX32 = '/^[0-9a-f]{32}$/D';
    private const HEX64 = '/^[0-9a-f]{64}$/D';
    private const B64U = '/^[A-Za-z0-9_-]+$/D';
    /** A sealed device name (§7.3): the same limit as PUT /v1/devices/self, wherever a name is stored. */
    private const B64U_NAME = '/^[A-Za-z0-9_-]{1,2000}$/D';
    /** A move proof (gkp, pwp, pwp2): b64url of 32 bytes. */
    private const B64U_PROOF = '/^[A-Za-z0-9_-]{1,100}$/D';
    /** A device's signature over its key-exchange key (dh_sig, §6): DER ECDSA P-256 (at most 72 bytes), base64url. */
    private const B64U_SIG = '/^[A-Za-z0-9_-]{1,200}$/D';

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64u(string $s): string
    {
        $r = base64_decode(strtr($s, '-_', '+/'), true);
        if ($r === false) {
            throw new HttpError(400, 'bad_base64');
        }
        return $r;
    }

    /** P-256 SPKI (base64url) → PEM, checked to be a P-256 EC key. */
    public static function pem(string $spkiB64u): string
    {
        $der = self::unb64u($spkiB64u);
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            throw new HttpError(400, 'bad_key');
        }
        $d = openssl_pkey_get_details($key);
        if (($d['type'] ?? null) !== OPENSSL_KEYTYPE_EC || ($d['ec']['curve_name'] ?? '') !== 'prime256v1') {
            throw new HttpError(400, 'bad_key', 'key must be P-256');
        }
        return $pem;
    }

    public static function deviceIdOf(string $spkiB64u): string
    {
        return substr(hash('sha256', self::unb64u($spkiB64u)), 0, 32);
    }

    public static function verify(string $spkiB64u, string $message, string $sigB64u): bool
    {
        $sig = self::unb64u($sigB64u);
        return openssl_verify($message, $sig, self::pem($spkiB64u), OPENSSL_ALGO_SHA256) === 1;
    }

    /** The text a device signs to bind its key-exchange key to its signing key (dh_sig, PROTOCOL.md §6). */
    public static function dhSigText(string $group, string $id, string $dhPub): string
    {
        return "mmcc v1 dh-key\n" . $group . "\n" . $id . "\n" . $dhPub;
    }

    /** True when $sig is $signPub's signature over the dh-key text; a signature that doesn't decode is false. */
    public static function dhSigOk(string $group, string $id, string $signPub, string $dhPub, string $sig): bool
    {
        try {
            return self::verify($signPub, self::dhSigText($group, $id, $dhPub), $sig);
        } catch (HttpError) {
            return false;
        }
    }

    /** The optional "dh_sig" of a device object or request body: null when absent or null, else 400 bad_field if malformed. */
    private function optDhSig(array $a): ?string
    {
        return ($a['dh_sig'] ?? null) === null ? null : $this->str($a, 'dh_sig', self::B64U_SIG);
    }

    /** 400 bad_signature when a given dh_sig doesn't verify for this device (join, rotate, group create). */
    private static function requireDhSig(?string $sig, string $group, string $id, string $signPub, string $dhPub): void
    {
        if ($sig !== null && !self::dhSigOk($group, $id, $signPub, $dhPub, $sig)) {
            throw new HttpError(400, 'bad_signature', 'dh_sig does not verify');
        }
    }

    /** Signed request: {"p": payload-json-string, "s": sig}. Key = payload.device.sign_pub. */
    private function signed(string $path, string $body): array
    {
        $outer = $this->json($body);
        $p = $this->str($outer, 'p', '/^\{.*\}$/sD');
        if (strlen($p) > 200000) {
            throw new HttpError(413, 'too_large');
        }
        $s = $this->str($outer, 's', self::B64U);
        $payload = $this->json($p);
        $dev = $payload['device'] ?? null;
        if (!is_array($dev)) {
            throw new HttpError(400, 'bad_field', 'device');
        }
        $pub = $this->str($dev, 'sign_pub', self::B64U);
        $id = $this->str($dev, 'id', self::HEX32);
        if (self::deviceIdOf($pub) !== $id) {
            throw new HttpError(400, 'bad_device_id');
        }
        $ts = $this->int($payload, 'ts');
        if (abs($ts - $this->now) > 5 * 60000) {
            throw new HttpError(400, 'stale_request');
        }
        if (!self::verify($pub, "mmcc v1 req\n" . $path . "\n" . $p, $s)) {
            throw new HttpError(401, 'bad_signature');
        }
        return $payload;
    }

    private function q(string $sql, array $args = []): \PDOStatement
    {
        $st = $this->db->prepare($sql);
        $st->execute($args);
        return $st;
    }

    private function one(string $sql, array $args = []): ?array
    {
        $r = $this->q($sql, $args)->fetch(PDO::FETCH_ASSOC);
        return $r === false ? null : $r;
    }

    /**
     * Counts one request for $key; 429 once $max requests were counted in the window. One statement, atomic:
     * a new or expired window starts at 1, otherwise the count goes up until it reaches $max and then stays.
     * MySQL reports 1 affected row for an insert, 2 for a changed row and 0 for an unchanged one (the connection
     * does not set PDO::MYSQL_ATTR_FOUND_ROWS), so 0 means the limit was already reached.
     */
    private function rateLimit(string $key, int $max, int $windowMs): void
    {
        $cut = $this->now - $windowMs; // a window that started at or before this has ended
        $n = $this->q('INSERT INTO rate_limits (k, window_start, count) VALUES (?, ?, 1)
                       ON DUPLICATE KEY UPDATE count = IF(window_start <= ?, 1, IF(count >= ?, count, count + 1)),
                                               window_start = IF(window_start <= ?, ?, window_start)',
            [$key, $this->now, $cut, $max, $cut, $this->now])->rowCount();
        if ($n === 0) {
            throw new HttpError(429, 'rate_limited');
        }
    }

    /** Per-IP brake on a flood: routes without a token, and requests whose token is refused. */
    private function ipLimit(): void
    {
        $this->rateLimit('ip:' . $this->ip, 3000, 60000); // clients upload pictures 4 at a time
    }

    /**
     * The cron key comes in the X-Cron-Key header. A key in the URL (?key=) ends up in access logs and the host's
     * statistics, so it is taken only when the config says 'cron_key_in_query' => true (for a web cron service that
     * can't send headers).
     */
    private function requireCronKey(array $q, array $headers): void
    {
        $key = (string) ($this->config['cron_key'] ?? '');
        $given = (string) ($headers['x-cron-key'] ?? (($this->config['cron_key_in_query'] ?? false) === true ? ($q['key'] ?? '') : ''));
        if ($key === '' || !hash_equals($key, $given)) {
            throw new HttpError(403, 'forbidden');
        }
    }

    private function authenticate(array $headers): void
    {
        $h = (string) ($headers['authorization'] ?? '');
        if (!preg_match('/^Bearer ([A-Za-z0-9_-]{20,100})$/', $h, $m)) {
            $this->ipLimit();
            throw new HttpError(401, 'no_token');
        }
        $row = $this->one(
            'SELECT d.*, g.state AS group_state FROM tokens t JOIN devices d ON d.id = t.device_id JOIN sync_groups g ON g.id = d.group_id
             WHERE t.token_hash = ? AND t.expires > ?',
            [hash('sha256', $m[1]), $this->now]
        );
        if ($row === null || $row['status'] !== 'approved' || !in_array($row['group_state'], ['active', 'moving_out'], true)) {
            $this->ipLimit();
            throw new HttpError(401, 'bad_token');
        }
        if ($row['group_state'] === 'moving_out' && $this->liveMoveOut($row['group_id']) === null) {
            $row['group_state'] = 'active'; // the freeze ran out: the move counts as aborted
        }
        $this->device = $row;
        if ($row['last_seen'] === null || $this->now - (int) $row['last_seen'] > self::LAST_SEEN_EVERY_MS) {
            $this->q('UPDATE devices SET last_seen = ? WHERE id = ?', [$this->now, $row['id']]);
        }
    }

    private function requireWriter(): void
    {
        if ((int) $this->device['view_only'] === 1) {
            throw new HttpError(403, 'view_only');
        }
    }

    private function group(string $id): array
    {
        $g = $this->one('SELECT * FROM sync_groups WHERE id = ?', [$id]);
        if ($g === null) {
            throw new HttpError(404, 'no_group');
        }
        return $g;
    }

    private static function kdfOut(array $g): array
    {
        return json_decode($g['kdf'], true);
    }

    // ---------------------------------------------------------------- auth

    private function authChallenge(array $in): array
    {
        $dev = $this->str($in, 'device', self::HEX32);
        $row = $this->one('SELECT d.status, g.state FROM devices d LEFT JOIN sync_groups g ON g.id = d.group_id WHERE d.id = ?', [$dev]);
        if ($row === null && $this->deviceMovedAway($dev)) {
            throw new HttpError(410, 'group_moved');
        }
        if ($row === null || $row['status'] !== 'approved' || !in_array($row['state'], ['active', 'moving_out'], true)) {
            throw new HttpError(403, 'not_approved');
        }
        // Counted only for a device that exists (an unknown id writes nothing), and per device and address, so a
        // stranger who knows a device id can't use up that device's sign-ins.
        $this->rateLimit('chal:' . $dev . ':' . $this->ip, 30, 60000);
        $c = self::b64u(random_bytes(32));
        $this->q('INSERT INTO challenges (challenge, device_id, expires) VALUES (?, ?, ?)', [$c, $dev, $this->now + 120000]);
        return ['challenge' => $c, 'expires' => $this->now + 120000];
    }

    private function authToken(array $in): array
    {
        $dev = $this->str($in, 'device', self::HEX32);
        $c = $this->str($in, 'challenge', self::B64U);
        $sig = $this->str($in, 'sig', self::B64U);
        $row = $this->one('SELECT * FROM challenges WHERE challenge = ? AND device_id = ?', [$c, $dev]);
        $this->q('DELETE FROM challenges WHERE challenge = ?', [$c]); // single use
        if ($row === null || (int) $row['expires'] < $this->now) {
            throw new HttpError(401, 'bad_challenge');
        }
        $d = $this->one('SELECT d.*, g.state AS group_state FROM devices d LEFT JOIN sync_groups g ON g.id = d.group_id WHERE d.id = ?', [$dev]);
        if ($d === null || $d['status'] !== 'approved' || !in_array($d['group_state'], ['active', 'moving_out'], true)) {
            throw new HttpError(403, 'not_approved');
        }
        if (!self::verify($d['sign_pub'], "mmcc v1 auth\n" . $c . "\n" . $dev, $sig)) {
            throw new HttpError(401, 'bad_signature');
        }
        $token = self::b64u(random_bytes(32));
        $exp = $this->now + self::TOKEN_MS;
        $this->q('INSERT INTO tokens (token_hash, device_id, expires) VALUES (?, ?, ?)', [hash('sha256', $token), $dev, $exp]);
        $out = ['token' => $token, 'expires' => $exp];
        if ($d['rotate_request'] !== null) {
            $out['rotate'] = json_decode($d['rotate_request'], true);
        }
        return $out;
    }

    // ---------------------------------------------------------------- groups

    private function createGroup(array $p): array
    {
        $this->rateLimit('group-create:' . $this->ip, 10, 3600000);
        $gid = $this->str($p, 'group', self::HEX32);
        $kdf = $p['kdf'] ?? null;
        if (!is_array($kdf) || ($kdf['alg'] ?? '') !== 'pbkdf2-sha256') {
            throw new HttpError(400, 'bad_field', 'kdf');
        }
        $iter = $this->int($kdf, 'iter', 10000, 10000000);
        $salt = $this->str($kdf, 'salt', self::B64U);
        $dev = $p['device'];
        $did = $dev['id'];
        $dh = $this->str($dev, 'dh_pub', self::B64U);
        self::pem($dh);
        $name = isset($dev['name']) ? $this->str($dev, 'name', self::B64U_NAME) : null;
        $dhSig = $this->optDhSig($dev);
        self::requireDhSig($dhSig, $gid, $did, $dev['sign_pub'], $dh);
        if ($this->one('SELECT id FROM sync_groups WHERE id = ?', [$gid]) !== null
            || $this->one('SELECT id FROM devices WHERE id = ?', [$did]) !== null) {
            throw new HttpError(409, 'exists');
        }
        $this->requireRoomForGroup();
        $this->db->beginTransaction();
        $this->q('INSERT INTO sync_groups (id, epoch, kdf, created) VALUES (?, 1, ?, ?)',
            [$gid, json_encode(['alg' => 'pbkdf2-sha256', 'iter' => $iter, 'salt' => $salt]), $this->now]);
        $this->q('INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, created, dh_sig) VALUES (?, ?, ?, ?, ?, \'approved\', 0, ?, ?)',
            [$did, $gid, $dev['sign_pub'], $dh, $name, $this->now, $dhSig]);
        $this->db->commit();
        return ['group' => $gid, 'epoch' => 1];
    }

    private function groupSelf(): array
    {
        $g = $this->group($this->device['group_id']);
        return ['group' => $g['id'], 'epoch' => (int) $g['epoch'], 'kdf' => self::kdfOut($g)];
    }

    private function groupEpoch(array $in): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $epoch = $this->int($in, 'epoch', 2);
        $st = $this->q('UPDATE sync_groups SET epoch = ? WHERE id = ? AND epoch = ?', [$epoch, $this->device['group_id'], $epoch - 1]);
        if ($st->rowCount() !== 1) {
            throw new HttpError(409, 'epoch_conflict');
        }
        return ['epoch' => $epoch];
    }

    // ---------------------------------------------------------------- pairing

    private function pairingStart(array $in): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $codeHash = $this->str($in, 'code_hash', self::HEX64);
        $viewOnly = !empty($in['view_only']) ? 1 : 0;
        $this->rateLimit('pair:' . $this->device['id'], 20, 3600000); // rows stay 7 days; a code clash is an oracle
        $id = bin2hex(random_bytes(16));
        try {
            $this->q('INSERT INTO pairings (id, group_id, code_hash, approver_id, view_only, status, created, expires) VALUES (?, ?, ?, ?, ?, \'open\', ?, ?)',
                [$id, $this->device['group_id'], $codeHash, $this->device['id'], $viewOnly, $this->now, $this->now + 600000]);
        } catch (\PDOException $e) {
            if (!self::isDuplicate($e)) {
                throw $e;
            }
            throw new HttpError(409, 'code_in_use');
        }
        return ['pairing' => $id, 'expires' => $this->now + 600000];
    }

    private function pairingJoin(array $p): array
    {
        $key = 'join:' . $this->ip;
        $codeHash = $this->str($p, 'code_hash', self::HEX64);
        $dev = $p['device'];
        $dh = $this->str($dev, 'dh_pub', self::B64U);
        self::pem($dh);
        $dhSig = $this->optDhSig($dev);
        // Every try counts before the lookup (so parallel guesses can't pass the limit); a right code gives its try
        // back, so the limit stays "5 failed joins per address in 10 minutes".
        $this->rateLimit($key, 5, 600000);
        $row = $this->one('SELECT * FROM pairings WHERE code_hash = ? AND status = \'open\' AND expires > ?', [$codeHash, $this->now]);
        if ($row === null) {
            throw new HttpError(404, 'no_pairing');
        }
        $this->q('UPDATE rate_limits SET count = count - 1 WHERE k = ? AND count > 0', [$key]);
        self::requireDhSig($dhSig, $row['group_id'], $dev['id'], $dev['sign_pub'], $dh);
        $existing = $this->one('SELECT status FROM devices WHERE id = ?', [$dev['id']]);
        if ($existing !== null) {
            throw new HttpError(409, 'device_exists');
        }
        $this->db->beginTransaction();
        // Only while still open: of two joins with the same code one wins, and the other leaves no pending row.
        if ($this->q('UPDATE pairings SET status = \'joined\', new_device_id = ? WHERE id = ? AND status = \'open\'', [$dev['id'], $row['id']])->rowCount() !== 1) {
            throw new HttpError(404, 'no_pairing');
        }
        try {
            $this->q('INSERT INTO devices (id, group_id, sign_pub, dh_pub, status, view_only, created, dh_sig) VALUES (?, ?, ?, ?, \'pending\', ?, ?, ?)',
                [$dev['id'], $row['group_id'], $dev['sign_pub'], $dh, (int) $row['view_only'], $this->now, $dhSig]);
        } catch (\PDOException $e) {
            if (!self::isDuplicate($e)) {
                throw $e;
            }
            throw new HttpError(409, 'device_exists');
        }
        $this->db->commit();
        $approver = $this->one('SELECT id, sign_pub, dh_pub FROM devices WHERE id = ?', [$row['approver_id']]);
        $g = $this->group($row['group_id']);
        return [
            'pairing' => $row['id'],
            'group' => $row['group_id'],
            'approver' => $approver,
            'kdf' => self::kdfOut($g),
            'view_only' => (int) $row['view_only'] === 1,
            'expires' => (int) $row['expires'],
        ];
    }

    private function pairingStatus(string $id, array $p): array
    {
        $row = $this->one('SELECT * FROM pairings WHERE id = ?', [$id]);
        if ($row === null || $row['new_device_id'] !== $p['device']['id']) {
            throw new HttpError(404, 'no_pairing');
        }
        return ['status' => $this->pairingState($row)];
    }

    private function pairingState(array $row): string
    {
        if (in_array($row['status'], ['open', 'joined'], true) && (int) $row['expires'] <= $this->now) {
            return 'expired';
        }
        return $row['status'] === 'joined' || $row['status'] === 'open' ? 'pending' : $row['status'];
    }

    private function pairingGet(string $id): array
    {
        $row = $this->one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', [$id, $this->device['group_id']]);
        if ($row === null) {
            throw new HttpError(404, 'no_pairing');
        }
        $out = ['pairing' => $id, 'status' => $this->pairingState($row), 'view_only' => (int) $row['view_only'] === 1,
            'approver' => $row['approver_id'], 'expires' => (int) $row['expires']];
        if ($row['new_device_id'] !== null) {
            $out['device'] = $this->one('SELECT id, sign_pub, dh_pub FROM devices WHERE id = ?', [$row['new_device_id']]);
        }
        if ($row['wrapped'] !== null && ($this->device['id'] === $row['new_device_id'] || $this->device['id'] === $row['approver_id'])) {
            $out['wrapped'] = json_decode($row['wrapped'], true);
            $nd = $this->one('SELECT approval FROM devices WHERE id = ?', [$row['new_device_id']]);
            $out['approval'] = $nd['approval'] ?? null;
            $out['kdf'] = self::kdfOut($this->group($row['group_id']));
        }
        return $out;
    }

    private function pairingApprove(string $id, array $in): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $row = $this->one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', [$id, $this->device['group_id']]);
        if ($row === null || $row['status'] !== 'joined' || (int) $row['expires'] <= $this->now) {
            throw new HttpError(409, 'not_joinable');
        }
        if ($row['approver_id'] !== $this->device['id']) {
            throw new HttpError(403, 'not_approver');
        }
        $w = $in['wrapped'] ?? null;
        if (!is_array($w)) {
            throw new HttpError(400, 'bad_field', 'wrapped');
        }
        $wrapped = ['n' => $this->str($w, 'n', self::B64U), 'c' => $this->str($w, 'c', self::B64U)];
        $approval = $this->str($in, 'approval', self::B64U);
        $msg = "mmcc v1 approve\n" . $row['group_id'] . "\n" . $row['new_device_id'] . "\n" . ((int) $row['view_only'] === 1 ? '1' : '0');
        if (!self::verify($this->device['sign_pub'], $msg, $approval)) {
            throw new HttpError(400, 'bad_approval');
        }
        $this->db->beginTransaction();
        $this->q('UPDATE pairings SET status = \'approved\', wrapped = ? WHERE id = ?', [json_encode($wrapped), $id]);
        $this->q('UPDATE devices SET status = \'approved\', approved_by = ?, approval = ?, needs_resync = 1, resync_since = ? WHERE id = ? AND status = \'pending\'',
            [$this->device['id'], $approval, $this->now, $row['new_device_id']]);
        $this->db->commit();
        return ['ok' => true, 'device' => $row['new_device_id']];
    }

    private function pairingCancel(string $id): array
    {
        $row = $this->one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', [$id, $this->device['group_id']]);
        if ($row === null) {
            throw new HttpError(404, 'no_pairing');
        }
        if (in_array($row['status'], ['open', 'joined'], true)) {
            $this->q('UPDATE pairings SET status = \'cancelled\' WHERE id = ?', [$id]);
            if ($row['new_device_id'] !== null) {
                $this->q('DELETE FROM devices WHERE id = ? AND status = \'pending\'', [$row['new_device_id']]);
            }
        }
        return ['ok' => true];
    }

    // ---------------------------------------------------------------- devices

    private function devices(): array
    {
        $rows = $this->deviceList();
        return ['devices' => $rows, 'self' => $this->device['id'], 'rev' => self::devicesRev($rows)];
    }

    /** The group's device list as GET /v1/devices gives it to this device. */
    private function deviceList(): array
    {
        $gid = $this->device['group_id'];
        $rows = $this->q('SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, needs_resync, resync_since, created, last_seen, kind, holds_all, dh_sig, rotate_request
                          FROM devices WHERE group_id = ? AND status <> \'pending\'
                          UNION ALL
                          SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, 0, NULL, created, NULL, NULL, NULL, dh_sig, NULL
                          FROM retired_devices WHERE group_id = ? ORDER BY created, id',
            [$gid, $gid])->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            if ($r['id'] === $this->device['id'] && $r['rotate_request'] !== null) {
                $r['rotate'] = json_decode($r['rotate_request'], true); // a writer asks this device to make a new key
            }
            unset($r['rotate_request']);
            $r['view_only'] = (int) $r['view_only'] === 1;
            $r['needs_resync'] = (int) $r['needs_resync'] === 1;
            $r['created'] = (int) $r['created'];
            $r['last_seen'] = $r['last_seen'] === null ? null : (int) $r['last_seen'];
            $r['resync_since'] = $r['resync_since'] === null ? null : (int) $r['resync_since'];
            $r['holds_all'] = $r['holds_all'] === null ? null : (int) $r['holds_all'] === 1;
        }
        unset($r);
        return $rows;
    }

    /**
     * "rev" of GET /v1/devices and "devices_rev" of a packets peek (PROTOCOL.md §7.3): SHA-256 hex of the list's JSON
     * without last_seen, so it changes when anything a client shows or checks changes, and not every 5 minutes.
     * Clients only compare it with the last value from the same server.
     */
    private static function devicesRev(array $rows): string
    {
        foreach ($rows as &$r) {
            unset($r['last_seen']);
        }
        unset($r);
        return hash('sha256', json_encode($rows, JSON_UNESCAPED_SLASHES));
    }

    private function deviceRename(array $in): array
    {
        $name = $this->str($in, 'name', self::B64U);
        if (strlen($name) > 2000) {
            throw new HttpError(400, 'bad_field', 'name');
        }
        $this->q('UPDATE devices SET name = ? WHERE id = ?', [$name, $this->device['id']]);
        return ['ok' => true];
    }

    /**
     * PUT /v1/devices/self/dh-sig (PROTOCOL.md §6, "Signed key-exchange keys"): a device that joined before servers
     * kept dh_sig signs its own key-exchange key. Checked against the row's own keys and group; no write when unchanged.
     * Frozen like rotation while the group moves (the order already lists the device rows).
     */
    private function deviceDhSig(array $in): array
    {
        $this->requireNotMoving();
        $sig = $this->str($in, 'dh_sig', self::B64U_SIG);
        $d = $this->device;
        if (!self::dhSigOk($d['group_id'], $d['id'], $d['sign_pub'], $d['dh_pub'], $sig)) {
            throw new HttpError(400, 'bad_signature', 'dh_sig does not verify');
        }
        if ($d['dh_sig'] !== $sig) {
            $this->q('UPDATE devices SET dh_sig = ? WHERE id = ?', [$sig, $d['id']]);
        }
        return ['ok' => true];
    }

    private const DEVICE_KINDS = ['desktop', 'android64', 'android32', 'ereader', 'other'];

    /** What this device is, for choosing who sends a full copy (PROTOCOL.md §6 step 6). View-only devices too. */
    private function deviceKind(array $in): array
    {
        $kind = $in['kind'] ?? null;
        if (!is_string($kind) || !in_array($kind, self::DEVICE_KINDS, true)) {
            throw new HttpError(400, 'bad_field', 'bad or missing field: kind');
        }
        $all = $in['holds_all'] ?? null;
        if (!is_bool($all)) {
            throw new HttpError(400, 'bad_field', 'bad or missing field: holds_all');
        }
        $this->q('UPDATE devices SET kind = ?, holds_all = ? WHERE id = ?', [$kind, $all ? 1 : 0, $this->device['id']]);
        return ['ok' => true];
    }

    private function deviceResynced(): array
    {
        $this->q('UPDATE devices SET needs_resync = 0 WHERE id = ?', [$this->device['id']]);
        return ['ok' => true];
    }

    private function deviceRevoke(string $id): array
    {
        if ($id !== $this->device['id']) {
            $this->requireWriter();
        }
        $this->requireNotMoving();
        $target = $this->one('SELECT * FROM devices WHERE id = ? AND group_id = ?', [$id, $this->device['group_id']]);
        if ($target === null) {
            throw new HttpError(404, 'no_device');
        }
        // A rotated row stays rotated: it approved its successor's key (a view-only device's new key is approved by
        // its own old key, which the chain rule accepts only from a rotated row), and a revoked row stays revoked.
        if (!in_array($target['status'], ['approved', 'pending'], true)) {
            throw new HttpError(409, 'not_revocable', 'the device is ' . $target['status']);
        }
        $this->db->beginTransaction();
        $this->q('UPDATE devices SET status = \'revoked\' WHERE id = ?', [$id]);
        $this->q('DELETE FROM tokens WHERE device_id = ?', [$id]);
        $this->q('DELETE FROM deliveries WHERE device_id = ? AND acked IS NULL', [$id]);
        $this->cancelPairingsOf($id);
        $this->db->commit();
        $this->deleteDeliveredPackets();
        return ['ok' => true];
    }

    /** Cancels the open pairings a device started, and removes the devices that joined them and wait (pending). */
    private function cancelPairingsOf(string $approver): void
    {
        $this->q('DELETE FROM devices WHERE status = \'pending\' AND id IN
                  (SELECT new_device_id FROM pairings WHERE approver_id = ? AND status IN (\'open\', \'joined\') AND new_device_id IS NOT NULL)', [$approver]);
        $this->q('UPDATE pairings SET status = \'cancelled\' WHERE approver_id = ? AND status IN (\'open\', \'joined\')', [$approver]);
    }

    // ---------------------------------------------------------------- packets

    private function packetUpload(string $body): array
    {
        if (strlen($body) > self::MAX_PACKET_BYTES) {
            throw new HttpError(413, 'too_large');
        }
        $env = $this->json($body);
        $h = $this->str($env, 'h', '/^\{.{2,4000}\}$/sD');
        $n = $this->str($env, 'n', '/^[A-Za-z0-9_-]{16}$/D');
        $c = $this->str($env, 'c', self::B64U);
        $s = $this->str($env, 's', self::B64U);
        $hdr = $this->json($h);
        $dev = $this->device;
        if (($hdr['v'] ?? null) !== 1) {
            throw new HttpError(400, 'bad_version');
        }
        $kind = $this->str($hdr, 'kind', '/^[a-z]{1,16}$/D');
        if (!in_array($kind, self::KINDS, true)) {
            throw new HttpError(400, 'bad_kind');
        }
        if ($this->str($hdr, 'group', self::HEX32) !== $dev['group_id'] || $this->str($hdr, 'sender', self::HEX32) !== $dev['id']) {
            throw new HttpError(403, 'wrong_sender');
        }
        if ($kind === 'request') {
            if (strlen($body) > self::MAX_REQUEST_BYTES) {
                throw new HttpError(413, 'too_large');
            }
        } else {
            $this->requireWriter();
        }
        $this->requireNotMoving();
        $seq = $this->int($hdr, 'seq', 1);
        $pktId = $this->str($hdr, 'id', self::HEX32);
        $epoch = $this->int($hdr, 'epoch', 1);
        $g = $this->group($dev['group_id']);
        if ($epoch !== (int) $g['epoch']) {
            throw new HttpError(409, 'wrong_epoch');
        }
        if (!self::verify($dev['sign_pub'], "mmcc v1 packet\n" . $h . "\n" . $n . "\n" . $c, $s)) {
            throw new HttpError(400, 'bad_signature');
        }
        $existing = $this->one('SELECT pid, packet_id FROM packets WHERE sender = ? AND seq = ?', [$dev['id'], $seq]);
        if ($existing !== null) {
            if ($existing['packet_id'] === $pktId) {
                return ['pid' => (int) $existing['pid'], 'duplicate' => true];
            }
            throw new HttpError(409, 'seq_used');
        }
        $approved = $this->q('SELECT id FROM devices WHERE group_id = ? AND status = \'approved\' AND id <> ?', [$dev['group_id'], $dev['id']])
            ->fetchAll(PDO::FETCH_COLUMN);
        $to = $hdr['to'] ?? null;
        if ($to === null) {
            $recipients = $approved;
        } elseif (is_array($to)) {
            $recipients = array_values(array_intersect($approved, array_filter($to, 'is_string')));
        } else {
            throw new HttpError(400, 'bad_field', 'to');
        }
        // The group's own sum is needed only when the whole server holds nearly a group quota: a group holds at most what
        // the server does, and the server's total is kept for a minute (serverBytes()), so most uploads sum nothing.
        $total = $this->serverBytes(strlen($body));
        if ($total + strlen($body) > 0.9 * self::GROUP_QUOTA_BYTES) {
            $used = (int) ($this->one('SELECT COALESCE(SUM(size), 0) AS s FROM packets WHERE group_id = ?', [$dev['group_id']])['s'] ?? 0);
            if ($used + strlen($body) > self::GROUP_QUOTA_BYTES) {
                throw new HttpError(507, 'quota');
            }
        }
        if ($recipients !== [] && $total + strlen($body) > $this->maxTotalBytes()) {
            throw new HttpError(507, 'server_full', 'this server is full');
        }
        if ($recipients === []) {
            return ['pid' => null, 'recipients' => 0];
        }
        $this->db->beginTransaction();
        try {
            $this->q('INSERT INTO packets (group_id, sender, seq, kind, packet_id, env, size, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$dev['group_id'], $dev['id'], $seq, $kind, $pktId, $body, strlen($body), $this->now, $this->now + self::RETENTION_MS]);
        } catch (\PDOException $e) {
            $this->db->rollBack();
            if (!self::isDuplicate($e)) {
                throw $e;
            }
            throw new HttpError(409, 'duplicate_packet');
        }
        $pid = (int) $this->db->lastInsertId();
        $ins = $this->db->prepare('INSERT INTO deliveries (pid, device_id) VALUES (?, ?)');
        foreach ($recipients as $r) {
            $ins->execute([$pid, $r]);
        }
        $this->db->commit();
        return ['pid' => $pid, 'recipients' => count($recipients)];
    }

    private function kindsParam(mixed $v): array
    {
        $kinds = is_string($v) && $v !== '' ? explode(',', $v) : (is_array($v) ? $v : self::KINDS);
        $kinds = array_values(array_intersect(self::KINDS, $kinds));
        if ($kinds === []) {
            throw new HttpError(400, 'bad_kinds');
        }
        return $kinds;
    }

    private function packetFetch(array $q): array
    {
        $kinds = $this->kindsParam($q['kinds'] ?? null);
        $in = implode(',', array_fill(0, count($kinds), '?'));
        if (in_array($q['peek'] ?? null, ['1', 'true'], true)) {
            return $this->packetPeek($kinds);
        }
        $limit = max(1, min(100, (int) ($q['limit'] ?? 50)));
        // Same order as p.pid (the join makes them equal), but named on the side whose index
        // deliveries(device_id, acked, pid) gives that order, so LIMIT can stop early (as on the Worker, where SQLite
        // otherwise sorts every waiting delivery of the device first).
        $rows = $this->q("SELECT p.pid, p.size FROM deliveries d JOIN packets p ON p.pid = d.pid
                          WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN ($in)
                          ORDER BY d.pid LIMIT " . ($limit + 1), array_merge([$this->device['id']], $kinds))->fetchAll(PDO::FETCH_ASSOC);
        $more = count($rows) > $limit;
        // At most FETCH_MAX_BYTES of envelopes per answer (always at least one): the answer takes about three times its
        // size in PHP memory, and a 28 MB answer (20 snapshot parts) died at a host's 128 MB memory_limit on every try.
        $pids = [];
        $bytes = 0;
        foreach (array_slice($rows, 0, $limit) as $r) {
            if ($pids !== [] && $bytes + (int) $r['size'] > self::FETCH_MAX_BYTES) {
                $more = true;
                break;
            }
            $pids[] = (int) $r['pid'];
            $bytes += (int) $r['size'];
        }
        $envs = [];
        if ($pids !== []) {
            $inq = implode(',', array_fill(0, count($pids), '?'));
            foreach ($this->q("SELECT pid, env FROM packets WHERE pid IN ($inq)", $pids)->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $envs[(int) $r['pid']] = $r['env'];
            }
        }
        $out = [];
        foreach ($pids as $pid) {
            if (isset($envs[$pid])) { // deleted since the list was read: it went first
                $out[] = ['pid' => $pid, 'env' => json_decode($envs[$pid], true)];
            }
        }
        return ['packets' => $out, 'more' => $more, 'resync' => (int) $this->device['needs_resync'] === 1];
    }

    /**
     * GET /v1/packets?peek=1 (PROTOCOL.md §7.3): whether anything of these kinds waits, without the envelopes, and the
     * device list's rev, so an idle sync is one request. Stops at the first waiting delivery (no ORDER BY, no COUNT).
     */
    private function packetPeek(array $kinds): array
    {
        $in = implode(',', array_fill(0, count($kinds), '?'));
        $waiting = $this->one("SELECT 1 AS x FROM deliveries d JOIN packets p ON p.pid = d.pid
                               WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN ($in) LIMIT 1",
            array_merge([$this->device['id']], $kinds)) !== null;
        return ['packets' => [], 'more' => $waiting, 'resync' => (int) $this->device['needs_resync'] === 1,
            'devices_rev' => self::devicesRev($this->deviceList())];
    }

    private function packetAck(array $in): array
    {
        $pids = $in['pids'] ?? null;
        if (!is_array($pids) || count($pids) > 1000) {
            throw new HttpError(400, 'bad_field', 'pids');
        }
        $pids = array_values(array_filter($pids, 'is_int'));
        if ($pids === []) {
            return ['acked' => 0];
        }
        $inq = implode(',', array_fill(0, count($pids), '?'));
        $st = $this->q("UPDATE deliveries SET acked = ? WHERE device_id = ? AND acked IS NULL AND pid IN ($inq)",
            array_merge([$this->now, $this->device['id']], $pids));
        $this->deleteDeliveredPackets($pids);
        return ['acked' => $st->rowCount()];
    }

    private function packetSkip(array $in): array
    {
        $kinds = $this->kindsParam($in['kinds'] ?? null);
        $inq = implode(',', array_fill(0, count($kinds), '?'));
        $pids = $this->q("SELECT d.pid FROM deliveries d JOIN packets p ON p.pid = d.pid WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN ($inq) ORDER BY d.pid",
            array_merge([$this->device['id']], $kinds))->fetchAll(PDO::FETCH_COLUMN);
        $pids = array_map('intval', $pids);
        $n = 0;
        foreach (array_chunk($pids, 500) as $chunk) {
            $n += $this->packetAck(['pids' => $chunk])['acked'];
        }
        return ['skipped' => $n];
    }

    /** Remove packets that every recipient has acknowledged. */
    private function deleteDeliveredPackets(?array $pids = null): void
    {
        if ($pids === null) {
            $this->q('DELETE FROM packets WHERE NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.pid = packets.pid AND d.acked IS NULL)');
            $this->q('DELETE FROM deliveries WHERE NOT EXISTS (SELECT 1 FROM packets p WHERE p.pid = deliveries.pid)');
            return;
        }
        $inq = implode(',', array_fill(0, count($pids), '?'));
        $done = $this->q("SELECT pid FROM deliveries WHERE pid IN ($inq) GROUP BY pid HAVING SUM(acked IS NULL) = 0", $pids)
            ->fetchAll(PDO::FETCH_COLUMN);
        if ($done !== []) {
            $inq2 = implode(',', array_fill(0, count($done), '?'));
            $this->q("DELETE FROM packets WHERE pid IN ($inq2)", $done);
            $this->q("DELETE FROM deliveries WHERE pid IN ($inq2)", $done);
        }
    }

    // ---------------------------------------------------------------- backup

    private function serverKey(): string
    {
        $k = self::unb64u((string) ($this->config['server_key'] ?? ''));
        if (strlen($k) !== 32) {
            throw new HttpError(500, 'server_key_missing');
        }
        return $k;
    }

    private function backupPut(array $in): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $tokenHash = $this->str($in, 'token_hash', self::HEX64);
        $blob = $this->str($in, 'blob', self::B64U);
        if (strlen($blob) < 20 || strlen($blob) > 20000) {
            throw new HttpError(400, 'bad_field', 'blob');
        }
        $nonce = random_bytes(12);
        $ct = openssl_encrypt($blob, 'aes-256-gcm', $this->serverKey(), OPENSSL_RAW_DATA, $nonce, $tag, $this->device['group_id']);
        $enc = self::b64u($nonce . $ct . $tag);
        $this->q('REPLACE INTO backups (group_id, token_hash, blob_enc, updated) VALUES (?, ?, ?, ?)',
            [$this->device['group_id'], $tokenHash, $enc, $this->now]);
        return ['ok' => true];
    }

    private function backupFetch(array $in): array
    {
        $this->rateLimit('bk-ip:' . $this->ip, 5, 600000);
        // No per-group limit: the token is 256 bits, and a per-group count let anyone who knows a group id lock its
        // recovery (the per-address limit above stays).
        $gid = $this->str($in, 'group', self::HEX32);
        $token = $this->str($in, 'token', self::B64U);
        $row = $this->one('SELECT * FROM backups WHERE group_id = ?', [$gid]);
        if ($row === null || !hash_equals($row['token_hash'], hash('sha256', $token))) {
            throw new HttpError(404, 'no_backup');
        }
        $raw = self::unb64u($row['blob_enc']);
        $blob = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $this->serverKey(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16), $gid);
        if ($blob === false) {
            throw new HttpError(500, 'backup_unreadable');
        }
        return ['blob' => $blob, 'kdf' => self::kdfOut($this->group($gid))];
    }

    private function backupDelete(): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $this->q('DELETE FROM backups WHERE group_id = ?', [$this->device['group_id']]);
        return ['ok' => true];
    }

    // ---------------------------------------------------------------- maintenance

    /**
     * The hourly cleanup also runs after about 1 in 200 answers, for installs without a cron job. bootstrap.php runs it
     * after the answer has gone out, so no client request waits for it or fails with it.
     */
    public static function cleanupDue(): bool
    {
        return random_int(1, 200) === 1;
    }

    public function cleanup(): array
    {
        $c = $this->q('DELETE FROM challenges WHERE expires < ?', [$this->now])->rowCount();
        $t = $this->q('DELETE FROM tokens WHERE expires < ?', [$this->now])->rowCount();
        $expiredPairings = $this->q('SELECT id, new_device_id FROM pairings WHERE status IN (\'open\', \'joined\') AND expires < ?', [$this->now])
            ->fetchAll(PDO::FETCH_ASSOC);
        foreach ($expiredPairings as $p) {
            $this->q('UPDATE pairings SET status = \'expired\' WHERE id = ?', [$p['id']]);
            if ($p['new_device_id'] !== null) {
                $this->q('DELETE FROM devices WHERE id = ? AND status = \'pending\'', [$p['new_device_id']]);
            }
        }
        $this->q('DELETE FROM pairings WHERE expires < ?', [$this->now - 7 * self::DAY]);
        // Pending rows whose pairing is no longer open (left by older releases, or a lost race): nothing can approve them.
        $this->q('DELETE FROM devices WHERE status = \'pending\' AND id NOT IN
                  (SELECT new_device_id FROM pairings WHERE status IN (\'open\', \'joined\') AND new_device_id IS NOT NULL)');
        $this->deleteDeliveredPackets(); // packets nobody waits for any more (G6)
        $old = $this->q('SELECT pid FROM packets WHERE expires < ?', [$this->now])->fetchAll(PDO::FETCH_COLUMN);
        foreach (array_chunk($old, 500) as $chunk) {
            $inq = implode(',', array_fill(0, count($chunk), '?'));
            $this->q("UPDATE devices SET needs_resync = 1, resync_since = {$this->now} WHERE id IN (SELECT device_id FROM deliveries WHERE acked IS NULL AND pid IN ($inq))", $chunk);
            $this->q("DELETE FROM deliveries WHERE pid IN ($inq)", $chunk);
            $this->q("DELETE FROM packets WHERE pid IN ($inq)", $chunk);
        }
        $this->q('DELETE FROM rate_limits WHERE window_start < ?', [$this->now - self::DAY]);
        return ['challenges' => $c, 'tokens' => $t, 'pairings' => count($expiredPairings), 'packets' => count($old)] + $this->moveCleanup();
    }

    /** Apply migrations/NNN_*.sql not yet applied (tracked in schema_migrations). */
    /**
     * Operator tool (cron key): empties one group's mailbox (packets and deliveries) and keeps the pairing
     * (group, devices, keys, approvals). "resync": "joined" (devices that were added to the group),
     * "all" or "none" marks who waits for a fresh full copy; senders see resync_since and resend.
     */
    private function adminPurge(array $in): array
    {
        $prefix = $this->str($in, 'group_prefix', '/^[0-9a-f]{6,32}+$/D');
        $groups = $this->q('SELECT id FROM sync_groups WHERE id LIKE ?', [$prefix . '%'])->fetchAll(PDO::FETCH_COLUMN);
        if (count($groups) !== 1) {
            throw new HttpError(404, 'no_group', count($groups) . ' groups match');
        }
        $gid = $groups[0];
        $resync = (string) ($in['resync'] ?? 'none');
        $pids = $this->q('SELECT pid FROM packets WHERE group_id = ?', [$gid])->fetchAll(PDO::FETCH_COLUMN);
        foreach (array_chunk($pids, 500) as $chunk) {
            $inq = implode(',', array_fill(0, count($chunk), '?'));
            $this->q("DELETE FROM deliveries WHERE pid IN ($inq)", $chunk);
            $this->q("DELETE FROM packets WHERE pid IN ($inq)", $chunk);
        }
        if ($resync === 'joined') {
            $this->q('UPDATE devices SET needs_resync = 1, resync_since = ? WHERE group_id = ? AND status = \'approved\' AND approved_by IS NOT NULL', [$this->now, $gid]);
        } elseif ($resync === 'all') {
            $this->q('UPDATE devices SET needs_resync = 1, resync_since = ? WHERE group_id = ? AND status = \'approved\'', [$this->now, $gid]);
        }
        $devices = $this->q('SELECT id, status, approved_by IS NOT NULL AS joined, needs_resync, resync_since, last_seen FROM devices WHERE group_id = ? ORDER BY created', [$gid])->fetchAll(PDO::FETCH_ASSOC);
        return ['group' => $gid, 'packets_deleted' => count($pids), 'devices' => $devices];
    }

    /**
     * migrate() unless $stamp exists; writes $stamp after a successful run. A stamp that can't be written only means
     * the check runs again next time.
     */
    public static function migrateOnce(PDO $db, string $dir, string $stamp): void
    {
        if (is_file($stamp)) {
            return;
        }
        self::migrate($db, $dir);
        $tmp = $stamp . '.' . bin2hex(random_bytes(6));
        if (@file_put_contents($tmp, (string) (int) (microtime(true) * 1000)) !== false) {
            if (!@rename($tmp, $stamp)) {
                @unlink($tmp);
            }
        }
    }

    /**
     * MySQL/MariaDB errors that mean a statement of a half-finished earlier run already took effect: 1050 table exists,
     * 1060 duplicate column name, 1061 duplicate key name. DDL commits at once and a migration is recorded only after
     * all its statements ran, so a run that stopped half way (time limit, a killed request) leaves some of them done;
     * the next run skips those instead of failing on every request.
     */
    private const MIGRATION_DONE_ERRORS = [1050, 1060, 1061];

    public static function migrate(PDO $db, string $dir): void
    {
        $db->exec('CREATE TABLE IF NOT EXISTS schema_migrations (name VARCHAR(100) NOT NULL PRIMARY KEY, applied BIGINT NOT NULL)');
        $done = $db->query('SELECT name FROM schema_migrations')->fetchAll(PDO::FETCH_COLUMN);
        $files = glob(rtrim($dir, '/') . '/*.sql') ?: [];
        sort($files);
        foreach ($files as $f) {
            $name = basename($f);
            if (in_array($name, $done, true)) {
                continue;
            }
            // Without the lock another request may be running the same statements: refuse, and the next request
            // tries again (connect() runs this before every request until the stamp is written).
            if ((int) $db->query("SELECT GET_LOCK('mmcc_migrate', 10)")->fetchColumn() !== 1) {
                throw new \RuntimeException('migrations: another run holds the lock; try again');
            }
            try {
                if (in_array($name, $db->query('SELECT name FROM schema_migrations')->fetchAll(PDO::FETCH_COLUMN), true)) {
                    continue;
                }
                $sql = preg_replace('/^\s*--.*$/m', '', (string) file_get_contents($f));
                foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
                    try {
                        $db->exec($stmt);
                    } catch (\PDOException $e) {
                        if (!in_array((int) ($e->errorInfo[1] ?? 0), self::MIGRATION_DONE_ERRORS, true)) {
                            throw $e;
                        }
                    }
                }
                $db->prepare('INSERT INTO schema_migrations (name, applied) VALUES (?, ?)')->execute([$name, (int) (microtime(true) * 1000)]);
            } finally {
                $db->query("SELECT RELEASE_LOCK('mmcc_migrate')");
            }
        }
    }
}

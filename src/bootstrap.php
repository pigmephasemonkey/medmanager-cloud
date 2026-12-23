<?php
declare(strict_types=1);

namespace MmCloud;

require_once __DIR__ . '/App.php';
require_once __DIR__ . '/Db.php';

/**
 * Loads the config file (kept outside the web root) and connects.
 * Config path: env MMCC_CONFIG, else ~/medmanager-cloud-config.php (two levels above the repo's parent).
 * The config returns an array: dsn, user, pass, server_key (base64url, 32 bytes), cron_key; optional move_key,
 * public_url, table_prefix (see PrefixedPdo in Db.php), max_groups and max_total_bytes (server-wide limits, defaults
 * 200 and 5 GB), trusted_proxies (addresses or CIDR ranges of a reverse proxy or CDN in front of the site, whose
 * CF-Connecting-IP / X-Forwarded-For then name the client), cron_key_in_query, and for the release installs
 * auto_update and auto_update_level (bin/update.php).
 */
function configPath(): string
{
    $path = getenv('MMCC_CONFIG') ?: '';
    if ($path === '') {
        $home = getenv('HOME') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['dir'] ?? '') : '');
        $path = rtrim((string) $home, '/') . '/medmanager-cloud-config.php';
    }
    return $path;
}

function config(): array
{
    $path = configPath();
    if (!is_file($path)) {
        throw new \RuntimeException('config missing');
    }
    $c = require $path;
    if (!is_array($c)) {
        throw new \RuntimeException('config invalid');
    }
    return $c;
}

/**
 * Connects and brings the tables up to date. All times are BIGINT milliseconds set by the PHP code (no SQL time
 * functions or TIMESTAMP columns), so the session time zone doesn't matter and isn't set.
 */
function connect(array $c): \PDO
{
    $opts = [
        \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
        \PDO::ATTR_EMULATE_PREPARES => false,
        \PDO::ATTR_STRINGIFY_FETCHES => true,
    ];
    $prefix = (string) ($c['table_prefix'] ?? '');
    $db = $prefix === ''
        ? new \PDO($c['dsn'], $c['user'], $c['pass'], $opts)
        : new PrefixedPdo($c['dsn'], $c['user'], $c['pass'], $opts, $prefix);
    App::migrateOnce($db, dirname(__DIR__) . '/migrations', migrationStamp($c));
    return $db;
}

/**
 * Folder for the server's small state files (migration stamp, storage total): the config file's folder, which has the
 * same owner and is outside the web root, else the temp folder. A shared temp folder (a host without per-account /tmp)
 * lets another account create a predictable file name first, so it is only the fallback.
 */
function stateDir(): string
{
    $dir = dirname(configPath());
    return is_dir($dir) && is_writable($dir) ? $dir : rtrim(sys_get_temp_dir(), '/');
}

/** The key that names this database's state files (config file, database, table prefix). */
function stateKey(array $c): string
{
    $path = configPath();
    $key = implode("\n", [realpath($path) ?: $path, (string) ($c['dsn'] ?? ''), (string) ($c['user'] ?? '')]);
    return ($c['table_prefix'] ?? '') !== '' ? $key . "\nprefix:" . $c['table_prefix'] : $key;
}

/**
 * Stamp file written after the migrations ran for this database and this set of migration files, so later requests
 * skip the migration check (a DDL statement and a query on every request). Named for a hash of the config file, the
 * database and the migration file names: a new migration, another database or another config checks again.
 */
function migrationStamp(array $c): string
{
    $files = array_map('basename', glob(dirname(__DIR__) . '/migrations/*.sql') ?: []);
    sort($files);
    return stateDir() . '/.mmcc-migrated-' . hash('sha256', stateKey($c) . "\n" . implode("\n", $files));
}

/** Whether $ip is one of $list (addresses or CIDR ranges, IPv4 or IPv6). */
function ipInList(string $ip, array $list): bool
{
    $bin = @inet_pton($ip);
    if ($bin === false) {
        return false;
    }
    foreach ($list as $entry) {
        [$net, $bits] = array_pad(explode('/', (string) $entry, 2), 2, null);
        $nb = @inet_pton(trim((string) $net));
        if ($nb === false || strlen($nb) !== strlen($bin)) {
            continue;
        }
        $bits = $bits === null ? strlen($nb) * 8 : max(0, min(strlen($nb) * 8, (int) $bits));
        $full = intdiv($bits, 8);
        if (substr($bin, 0, $full) !== substr($nb, 0, $full)) {
            continue;
        }
        $rest = $bits % 8;
        if ($rest === 0 || ((ord($bin[$full]) ^ ord($nb[$full])) & (0xff << (8 - $rest)) & 0xff) === 0) {
            return true;
        }
    }
    return false;
}

/**
 * The client's address. REMOTE_ADDR, unless it is one of the config's trusted_proxies: then CF-Connecting-IP, else
 * the right-most X-Forwarded-For entry that isn't a trusted proxy (entries further left are the client's own claim).
 */
function clientIp(array $c, array $headers): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    $trusted = is_array($c['trusted_proxies'] ?? null) ? $c['trusted_proxies'] : [];
    if ($trusted === [] || !ipInList($ip, $trusted)) {
        return $ip;
    }
    $cf = trim($headers['cf-connecting-ip'] ?? '');
    if ($cf !== '' && @inet_pton($cf) !== false) {
        return $cf;
    }
    foreach (array_reverse(array_map('trim', explode(',', $headers['x-forwarded-for'] ?? ''))) as $h) {
        if (@inet_pton($h) === false) {
            break;
        }
        if (!ipInList($h, $trusted)) {
            return $h;
        }
    }
    return $ip;
}

/** Serve one HTTP request from PHP's globals. */
function serve(): void
{
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Strict-Transport-Security: max-age=31536000');
    try {
        $c = config();
        $db = connect($c);
        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (str_starts_with($k, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($k, 5)))] = (string) $v;
            }
        }
        if (!isset($headers['authorization']) && isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
            $headers['authorization'] = (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
        }
        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 6 * 1024 * 1024) {
            throw new HttpError(413, 'too_large'); // as the Workers server: refused before it is read
        }
        $body = (string) file_get_contents('php://input', false, null, 0, 6 * 1024 * 1024);
        $now = null;
        $ip = clientIp($c, $headers);
        $c['usage_cache'] = stateDir() . '/.mmcc-usage-' . hash('sha256', stateKey($c));
        // 'test_mode' => true (only in the config tests/api/run-php.sh writes) lets the shared API tests set
        // the clock and the caller's IP. Never set it on a live server: it would let anyone dodge the rate limits.
        if (($c['test_mode'] ?? false) === true) {
            if (preg_match('/^\d{1,16}$/D', $headers['x-mmcc-test-now'] ?? '')) {
                $now = (int) $headers['x-mmcc-test-now'];
            }
            if (($headers['x-mmcc-test-ip'] ?? '') !== '') {
                $ip = $headers['x-mmcc-test-ip'];
            }
            foreach (['max_groups' => 'x-mmcc-test-max-groups', 'max_total_bytes' => 'x-mmcc-test-max-bytes'] as $k => $h) {
                if (preg_match('/^\d{1,16}$/D', $headers[$h] ?? '')) {
                    $c[$k] = (int) $headers[$h];
                    unset($c['usage_cache']);
                }
            }
        }
        $app = new App($db, $c, $now);
        [$status, $out] = $app->handle($_SERVER['REQUEST_METHOD'] ?? 'GET', $_SERVER['REQUEST_URI'] ?? '/', $body, $headers, $ip);
    } catch (HttpError $e) {
        [$status, $out] = [$e->status, ['error' => $e->err, 'message' => $e->getMessage()]];
    } catch (\Throwable $e) {
        error_log('mmcc: ' . get_class($e) . ': ' . $e->getMessage());
        // A missing table or column (a database emptied or restored after the stamp was written): check the
        // migrations again on the next request.
        if ($e instanceof \PDOException && in_array((string) $e->getCode(), ['42S02', '42S22'], true) && isset($c)) {
            @unlink(migrationStamp($c));
        }
        [$status, $out] = [500, ['error' => 'server_error', 'message' => 'internal error']];
    }
    http_response_code($status);
    $json = (string) json_encode($out, JSON_UNESCAPED_SLASHES);
    // gzip (level 1: cheap) for clients that ask; envelopes are base64, so a packet fetch shrinks by about a quarter.
    // Not when PHP or the host already compresses (zlib.output_compression).
    if (strlen($json) > 1024 && function_exists('gzencode') && !filter_var(ini_get('zlib.output_compression'), FILTER_VALIDATE_BOOLEAN)
        && preg_match('/\bgzip\b(?!\s*;\s*q\s*=\s*0(\.0*)?\s*(,|$))/i', (string) ($_SERVER['HTTP_ACCEPT_ENCODING'] ?? '')) === 1) {
        $gz = gzencode($json, 1);
        if ($gz !== false) {
            header('Content-Encoding: gzip');
            header('Vary: Accept-Encoding');
            $json = $gz;
        }
    }
    header('Content-Length: ' . strlen($json));
    echo $json;
    if (isset($app) && App::cleanupDue()) {
        // After the answer: the client has every byte (Content-Length) and doesn't wait for the cleanup.
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        } else {
            while (ob_get_level() > 0 && @ob_end_flush()) {
                // send what PHP's own output buffers hold
            }
            @flush();
        }
        try {
            $app->cleanup();
        } catch (\Throwable $e) {
            error_log('mmcc cleanup: ' . get_class($e) . ': ' . $e->getMessage());
        }
    }
}

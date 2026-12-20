<?php
declare(strict_types=1);

namespace MmCloud;

require_once __DIR__ . '/App.php';
require_once __DIR__ . '/Db.php';

/**
 * Loads the config file (kept outside the web root) and connects.
 * Config path: env MMCC_CONFIG, else ~/medmanager-cloud-config.php (two levels above the repo's parent).
 * The config returns an array: dsn, user, pass, server_key (base64url, 32 bytes), cron_key; optional move_key,
 * public_url, table_prefix (see PrefixedPdo in Db.php), and for the release installs auto_update and auto_update_level
 * (bin/update.php).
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
 * Stamp file written after the migrations ran for this database and this set of migration files, so later requests
 * skip the migration check (a DDL statement and a query on every request). Named for a hash of the config file, the
 * database and the migration file names: a new migration, another database or another config checks again.
 */
function migrationStamp(array $c): string
{
    $files = array_map('basename', glob(dirname(__DIR__) . '/migrations/*.sql') ?: []);
    sort($files);
    $path = configPath();
    $key = implode("\n", [realpath($path) ?: $path, (string) ($c['dsn'] ?? ''), (string) ($c['user'] ?? ''), ...$files]);
    if (($c['table_prefix'] ?? '') !== '') {
        $key .= "\nprefix:" . $c['table_prefix']; // unchanged stamp names for installs without a prefix
    }
    return rtrim(sys_get_temp_dir(), '/') . '/mmcc-migrated-' . hash('sha256', $key);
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
        $body = (string) file_get_contents('php://input', false, null, 0, 6 * 1024 * 1024);
        $now = null;
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        // 'test_mode' => true (only in the config tests/api/run-php.sh writes) lets the shared API tests set
        // the clock and the caller's IP. Never set it on a live server: it would let anyone dodge the rate limits.
        if (($c['test_mode'] ?? false) === true) {
            if (preg_match('/^\d{1,16}$/D', $headers['x-mmcc-test-now'] ?? '')) {
                $now = (int) $headers['x-mmcc-test-now'];
            }
            if (($headers['x-mmcc-test-ip'] ?? '') !== '') {
                $ip = $headers['x-mmcc-test-ip'];
            }
        }
        $app = new App($db, $c, $now);
        [$status, $out] = $app->handle($_SERVER['REQUEST_METHOD'] ?? 'GET', $_SERVER['REQUEST_URI'] ?? '/', $body, $headers, $ip);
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
    echo json_encode($out, JSON_UNESCAPED_SLASHES);
}

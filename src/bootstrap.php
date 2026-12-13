<?php
declare(strict_types=1);

namespace MmCloud;

require_once __DIR__ . '/App.php';

/**
 * Loads the config file (kept outside the web root) and connects.
 * Config path: env MMCC_CONFIG, else ~/medmanager-cloud-config.php (two levels above the repo's parent).
 * The config returns an array: dsn, user, pass, server_key (base64url, 32 bytes), cron_key.
 */
function config(): array
{
    $path = getenv('MMCC_CONFIG') ?: '';
    if ($path === '') {
        $home = getenv('HOME') ?: (function_exists('posix_getpwuid') ? (posix_getpwuid(posix_geteuid())['dir'] ?? '') : '');
        $path = rtrim((string) $home, '/') . '/medmanager-cloud-config.php';
    }
    if (!is_file($path)) {
        throw new \RuntimeException('config missing');
    }
    $c = require $path;
    if (!is_array($c)) {
        throw new \RuntimeException('config invalid');
    }
    return $c;
}

function connect(array $c): \PDO
{
    $db = new \PDO($c['dsn'], $c['user'], $c['pass'], [
        \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
        \PDO::ATTR_EMULATE_PREPARES => false,
        \PDO::ATTR_STRINGIFY_FETCHES => true,
    ]);
    $db->exec("SET time_zone = '+00:00'");
    App::migrate($db, dirname(__DIR__) . '/migrations');
    return $db;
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
        [$status, $out] = [500, ['error' => 'server_error', 'message' => 'internal error']];
    }
    http_response_code($status);
    echo json_encode($out, JSON_UNESCAPED_SLASHES);
}

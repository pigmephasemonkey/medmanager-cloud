<?php
// Fake cPanel API for tests/release/installer.php (PHP built-in server router). Creates real databases and users
// in the local MariaDB as root. Env: MOCK_DIR (call log and crontab), MOCK_AUTH ("user:token").
declare(strict_types=1);

$dir = getenv('MOCK_DIR');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
parse_str((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_QUERY), $q);
file_put_contents("$dir/calls.log", json_encode(['path' => $path, 'q' => $q]) . "\n", FILE_APPEND);
header('Content-Type: application/json');
if (($_SERVER['HTTP_AUTHORIZATION'] ?? '') !== 'cpanel ' . getenv('MOCK_AUTH')) {
    http_response_code(401);
    echo 'unauthorized';
    return true;
}
$root = new PDO('mysql:unix_socket=/run/mysqld/mysqld.sock', 'root', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$ok = fn($data) => print(json_encode(['apiversion' => 3, 'module' => 'x', 'func' => 'y',
    'result' => ['status' => 1, 'data' => $data, 'errors' => null, 'messages' => null, 'metadata' => [], 'warnings' => null]]));
$fail = fn($msg) => print(json_encode(['result' => ['status' => 0, 'data' => null, 'errors' => [$msg]]]));
$name = fn($s) => preg_match('/^[a-z0-9_]{1,64}$/', (string) $s) ? $s : throw new Exception('bad name');
try {
    switch ($path) {
        case '/execute/Mysql/get_restrictions':
            $ok(['prefix' => 'mmitest_', 'max_database_name_length' => 64, 'max_username_length' => 16]);
            break;
        case '/execute/Mysql/list_databases':
            $out = [];
            foreach ($root->query("SHOW DATABASES LIKE 'mmitest\\_%'")->fetchAll(PDO::FETCH_COLUMN) as $db) {
                $users = $root->query("SELECT DISTINCT User FROM mysql.db WHERE Db = " . $root->quote($db))->fetchAll(PDO::FETCH_COLUMN);
                $out[] = ['database' => $db, 'disk_usage' => 0, 'users' => $users];
            }
            $ok($out);
            break;
        case '/execute/Mysql/create_database':
            $root->exec('CREATE DATABASE `' . $name($q['name']) . '`');
            $ok(null);
            break;
        case '/execute/Mysql/create_user':
            if ($root->query("SELECT COUNT(*) FROM mysql.user WHERE User = " . $root->quote($q['name']))->fetchColumn() > 0) {
                $fail('The user already exists.');
                break;
            }
            $root->exec("CREATE USER '" . $name($q['name']) . "'@'localhost' IDENTIFIED BY " . $root->quote($q['password']));
            $ok(null);
            break;
        case '/execute/Mysql/set_privileges_on_database':
            if (($q['privileges'] ?? '') !== 'ALL PRIVILEGES') {
                throw new Exception('unexpected privileges');
            }
            $root->exec('GRANT ALL PRIVILEGES ON `' . $name($q['database']) . "`.* TO '" . $name($q['user']) . "'@'localhost'");
            $ok(null);
            break;
        case '/json-api/cpanel':
            $cron = "$dir/crontab.json";
            $lines = is_file($cron) ? json_decode(file_get_contents($cron), true) : [];
            if (($q['cpanel_jsonapi_apiversion'] ?? '') !== '2' || ($q['cpanel_jsonapi_module'] ?? '') !== 'Cron') {
                throw new Exception('unexpected API 2 call');
            }
            if ($q['cpanel_jsonapi_func'] === 'listcron') {
                echo json_encode(['cpanelresult' => ['apiversion' => 2, 'func' => 'listcron', 'module' => 'Cron', 'data' => $lines, 'event' => ['result' => 1]]]);
            } elseif ($q['cpanel_jsonapi_func'] === 'add_line') {
                foreach (['command', 'minute', 'hour', 'day', 'month', 'weekday'] as $k) {
                    if (!isset($q[$k]) || $q[$k] === '') {
                        throw new Exception("add_line without $k");
                    }
                }
                $lines[] = array_intersect_key($q, array_flip(['command', 'minute', 'hour', 'day', 'month', 'weekday']));
                file_put_contents($cron, json_encode($lines));
                echo json_encode(['cpanelresult' => ['apiversion' => 2, 'func' => 'add_line', 'module' => 'Cron',
                    'data' => [['linekey' => '1', 'statusmsg' => 'crontab installed', 'status' => 1]], 'event' => ['result' => 1]]]);
            }
            break;
        default:
            http_response_code(404);
            $fail('no such function');
    }
} catch (Throwable $e) {
    $fail($e->getMessage());
}
return true;

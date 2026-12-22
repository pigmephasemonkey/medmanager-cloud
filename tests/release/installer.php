<?php
// Tests for mminstall.cpanel.php against a fake cPanel API (tests/release/mock-cpanel.php, which makes real
// MariaDB databases as root), a fake release folder signed with a test key, and the installed site served by PHP's
// built-in server.   php tests/release/installer.php     (needs root access to the local MariaDB over its socket)
// Live cPanel calls are not covered here: the fake API answers the way cPanel's documentation describes.
declare(strict_types=1);

$root = dirname(__DIR__, 2);
require __DIR__ . '/build.php';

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

$tmp = sys_get_temp_dir() . '/mmcc-installer-' . bin2hex(random_bytes(4));
$gh = "$tmp/gh";
$home = "$tmp/home";
$site = "$tmp/site";
$mock = "$tmp/mock";
foreach ([$gh, $home, $site, $mock] as $d) {
    mkdir($d, 0755, true);
}
$rootDb = new PDO('mysql:unix_socket=/run/mysqld/mysqld.sock', 'root', '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$cleanDb = function () use ($rootDb) {
    foreach ($rootDb->query("SHOW DATABASES LIKE 'mmitest\\_%'")->fetchAll(PDO::FETCH_COLUMN) as $db) {
        $rootDb->exec("DROP DATABASE `$db`");
    }
    foreach ($rootDb->query("SELECT User FROM mysql.user WHERE User LIKE 'mmitest\\_%'")->fetchAll(PDO::FETCH_COLUMN) as $u) {
        $rootDb->exec("DROP USER '$u'@'localhost'");
    }
};
$cleanDb();

$priv = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($priv, $privPem);
$pubPem = openssl_pkey_get_details($priv)['key'];
build_release($root, $gh, '1.0.0', $privPem);
publish_latest($gh, '1.0.0');

$token = 'TESTTOKEN0123456789ABCDEFGHIJKLM';
$procs = [];
$serve = function (string $cmd) use (&$procs, $tmp): void {
    $procs[] = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$tmp/server.log", 'a'], 2 => ['file', "$tmp/server.log", 'a']], $p);
};
$serve('exec php -S 127.0.0.1:8095 -t ' . escapeshellarg($gh));
$serve(sprintf('MOCK_DIR=%s MOCK_AUTH=%s exec php -S 127.0.0.1:8093 %s', escapeshellarg($mock), escapeshellarg("mmitest:$token"),
    escapeshellarg(__DIR__ . '/mock-cpanel.php')));
$serve(sprintf('HOME=%s SITE_DIR=%s exec php -S 127.0.0.1:8094 %s', escapeshellarg($home), escapeshellarg($site), escapeshellarg(__DIR__ . '/site-router.php')));
mkdir("$tmp/web");
$serve(sprintf('exec php -S 127.0.0.1:8096 -t %s', escapeshellarg("$tmp/web")));
register_shutdown_function(function () use (&$procs, $tmp, $cleanDb) {
    foreach ($procs as $p) {
        proc_terminate($p);
    }
    $cleanDb();
    exec('rm -rf ' . escapeshellarg($tmp));
});
usleep(800000);

// ---- the page itself (web request): form first, nothing before a token
copy("$root/mminstall.cpanel.php", "$tmp/web/mminstall.cpanel.php");
$page = (string) @file_get_contents('http://127.0.0.1:8096/mminstall.cpanel.php');
check(str_contains($page, 'cPanel API token') && str_contains($page, 'Manage API Tokens'), 'GET shows the token form');
check(str_contains($page, 'name="cpuser" value=""'), 'GET fills in no user name (PHP-22)');
$ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded',
    'content' => http_build_query(['cpuser' => 'someone', 'token' => 'short', 'step' => 'install'])]]);
$page = (string) @file_get_contents('http://127.0.0.1:8096/mminstall.cpanel.php', false, $ctx);
check(str_contains($page, 'Enter your cPanel user name and an API token') && !is_dir("$tmp/web/mmcloud"), 'bad token: form again, nothing done');
check(scandir("$tmp/web") === ['.', '..', 'mminstall.cpanel.php'], 'web folder untouched');
exec('php ' . escapeshellarg("$tmp/web/mminstall.cpanel.php") . ' 2>&1', $o, $rc);
check($rc === 1, 'CLI run refused');

// ---- the install, through the library functions with the fake API
copy("$root/mminstall.cpanel.php", "$site/mminstall.cpanel.php");
define('MMINSTALL_LIB', true);
define('MMI_TEST_API', 'http://127.0.0.1:8093');
define('MMI_TEST_BASE', 'http://127.0.0.1:8095');
define('MMI_TEST_PUBLIC_KEY', $pubPem);
define('MMI_TEST_SCHEME', 'http');
putenv("HOME=$home");
putenv('MMCC_CONFIG');
$_SERVER['HTTP_HOST'] = '127.0.0.1:8094';
$_SERVER['SCRIPT_NAME'] = '/mminstall.cpanel.php';
require "$site/mminstall.cpanel.php";

check(mmi_home() === $home && mmi_config_path() === "$home/medmanager-cloud-config.php", 'home and config path');
check(mmi_db_names(['prefix' => 'cpuser_', 'max_database_name_length' => 64, 'max_username_length' => 16], [])
    === ['cpuser_mmcloud', 'cpuser_mmcloud'], 'db names');
check(mmi_db_names(['prefix' => 'averylonguser_', 'max_database_name_length' => 64, 'max_username_length' => 16],
    [['database' => 'averylonguser_mmcloud', 'users' => ['averylonguser_mm']]]) === ['averylonguser_mmcloud1', 'averylonguser_m1'],
    'db names: taken and length limit ' . json_encode(mmi_db_names(['prefix' => 'averylonguser_', 'max_database_name_length' => 64, 'max_username_length' => 16],
        [['database' => 'averylonguser_mmcloud', 'users' => ['averylonguser_mm']]])));
check(mmi_db_names(['prefix' => null], [])[0] === 'mmcloud', 'db names without a prefix');

$bad = new MmiCpanel('mmitest', 'WRONGTOKEN0123456789ABCDEFGHIJKL');
try {
    $bad->uapi('Mysql', 'get_restrictions');
    check(false, 'wrong token refused');
} catch (MmiApiError $e) {
    check($e->getCode() === 401, 'wrong token refused: ' . $e->getMessage());
}
$cp = new MmiCpanel('mmitest', $token);
check(mmi_checks_ok(mmi_checks("$site/mmcloud")), 'environment checks pass here: ' . json_encode(mmi_checks("$site/mmcloud")));
file_put_contents("$site/index.html", 'existing website');
check(!mmi_folder_is_free($site), 'a folder with a website is not free');

$log = [];
$info = mmi_install($cp, ['folder' => 'mmcloud', 'auto_update' => true, 'level' => 'patch'], $log);
$flat = implode("\n", array_map(fn($l) => ($l[0] === true ? 'ok ' : ($l[0] === false ? 'FAIL ' : 'warn ')) . $l[1], $log));
check($info['smoke'] === null, "install smoke check passes:\n$flat");
check(!str_contains($flat, 'FAIL'), "no failed steps:\n$flat");
$cfgPath = "$home/medmanager-cloud-config.php";
$cfg = require $cfgPath;
check((fileperms($cfgPath) & 0777) === 0600, 'config mode 0600');
check($cfg['dsn'] === 'mysql:host=localhost;dbname=mmitest_mmcloud;charset=utf8mb4' && $cfg['user'] === 'mmitest_mmcloud'
    && strlen($cfg['pass']) === 40, 'config database ' . $cfg['dsn']);
check(strlen(base64_decode(strtr($cfg['server_key'], '-_', '+/'))) === 32 && $info['server_key'] === $cfg['server_key'], 'server_key 32 bytes, shown once');
check(strlen($cfg['cron_key']) >= 40 && openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n"
    . chunk_split(base64_encode(base64_decode(strtr($cfg['move_key'], '-_', '+/'))), 64, "\n") . "-----END PRIVATE KEY-----\n") !== false, 'cron_key and move_key');
check($cfg['public_url'] === 'http://127.0.0.1:8094/mmcloud' && $cfg['auto_update'] === true && $cfg['auto_update_level'] === 'patch', 'public_url and update options');
check($info['public_url'] === 'http://127.0.0.1:8094/mmcloud', 'address for the app');
check(trim(file_get_contents("$home/medmanager-cloud/current")) === '1.0.0' && is_file("$home/medmanager-cloud/update.php")
    && is_file("$home/medmanager-cloud/cron.php"), 'release layout');
check(str_contains(file_get_contents("$site/mmcloud/.htaccess"), 'RewriteBase /mmcloud/') && !str_contains(file_get_contents("$site/mmcloud/.htaccess"), 'stealthit'),
    'subfolder .htaccess');
check(file_get_contents("$site/index.html") === 'existing website', 'the website next to it is untouched');
$srv = json_decode((string) @file_get_contents('http://127.0.0.1:8094/mmcloud/v1/server'), true);
check(($srv['move'] ?? null) === true && ($srv['url'] ?? '') === 'http://127.0.0.1:8094/mmcloud' && ($srv['release'] ?? '') === '1.0.0',
    'GET /v1/server: move key and address ' . json_encode($srv));
$cron = json_decode((string) @file_get_contents("$mock/crontab.json"), true) ?: [];
check(count($cron) === 2 && str_ends_with($cron[0]['command'], "$home/medmanager-cloud/cron.php >/dev/null")
    && $cron[0]['hour'] === '*' && str_ends_with($cron[1]['command'], "$home/medmanager-cloud/update.php")
    && preg_match('/^\d,\d+,\d+,\d+$/', $cron[1]['hour']) === 1 && (int) $cron[0]['minute'] <= 59, 'two cron jobs ' . json_encode($cron));
$calls = array_map(fn($l) => json_decode($l, true)['path'], file("$mock/calls.log"));
check(!in_array('/execute/LangPHP/php_set_vhost_versions', $calls, true), 'PHP version left alone when it is new enough');
foreach (file("$mock/calls.log") as $l) {
    check(!str_contains($l, $token), 'token never in a query string');
}
// The server's own tables were made on the first request (migrations), in the new database.
$tables = $rootDb->query('SHOW TABLES FROM mmitest_mmcloud')->fetchAll(PDO::FETCH_COLUMN);
check(in_array('devices', $tables, true) && in_array('schema_migrations', $tables, true), 'migrations ran in the new database');

// ---- run again: repair, keeps config, database and cron jobs
$log = [];
$info2 = mmi_install($cp, ['folder' => 'mmcloud', 'auto_update' => false, 'level' => 'minor'], $log);
$cfg2 = require $cfgPath;
check($info2['smoke'] === null && $info2['server_key'] === null, 'second run: no new server key shown');
check($cfg2['server_key'] === $cfg['server_key'] && $cfg2['pass'] === $cfg['pass'] && $cfg2['move_key'] === $cfg['move_key'], 'second run keeps keys and database');
check($cfg2['auto_update'] === false && $cfg2['auto_update_level'] === 'minor', 'second run updates the update options');
check(count(json_decode(file_get_contents("$mock/crontab.json"), true)) === 2, 'second run adds no duplicate cron jobs');
check(count(array_filter(file("$mock/calls.log"), fn($l) => str_contains($l, 'create_database'))) === 1, 'second run creates no database');

// ---- the site root: an existing cPanel handler block in .htaccess is kept
$site2 = "$tmp/site2";
mkdir($site2);
$block = "# php -- BEGIN cPanel-generated handler, do not edit\n# Set the \"ea-php83\" package as the default \"PHP\" programming language.\n<IfModule mime_module>\n  AddHandler application/x-httpd-ea-php83 .php .php8 .phtml\n</IfModule>\n# php -- END cPanel-generated handler, do not edit\n";
file_put_contents("$site2/.htaccess", $block);
copy("$root/mminstall.cpanel.php", "$site2/mminstall.cpanel.php");
check(mmi_folder_is_free($site2), 'a folder with only cPanel\'s handler lines counts as free');
$ht = mmi_cpanel_blocks($block) . "# MedManager Cloud Connect server: ...\nRewriteEngine On\n";
check(str_starts_with($ht, $block), 'handler block kept in front');
check(trim(mmi_cpanel_blocks($ht, true)) === '', 'our own .htaccess plus the block still counts as free');

// PHP-22: between pages the token travels sealed, the key in a cookie
$sealed = mmi_seal(['u' => 'mmitest', 't' => 'TOKEN1234567890ABCDEF'], $k);
check(!str_contains((string) base64_decode(strtr($sealed, '-_', '+/')), 'TOKEN1234567890ABCDEF') && !str_contains($sealed, 'mmitest'), 'the sealed text holds neither token nor user');
$_COOKIE['mmi_k'] = $k;
check(mmi_unseal($sealed) === ['u' => 'mmitest', 't' => 'TOKEN1234567890ABCDEF'], 'unsealed with the cookie');
$_COOKIE['mmi_k'] = mmi_b64u(random_bytes(32));
check(mmi_unseal($sealed) === null && mmi_unseal('junk') === null, 'another cookie or junk opens nothing');
unset($_COOKIE['mmi_k']);

// PHP-7: installing into the installer's own folder keeps the installer reachable
$rootHt = mmi_keep_installer(\MmCloud\Release::docrootHtaccess('/', false));
check(strpos($rootHt, "RewriteRule ^mminstall\\.cpanel\\.php$ - [L]\nRewriteRule .* - [R=404,L]") !== false, 'the installer is let through before the 404 rule');
check(mmi_keep_installer($rootHt) === $rootHt, 'only once');

// PHP-6: the newest release by version from releases.atom; GitHub's "Latest" mark doesn't matter
build_release($root, $gh, '2026.1222.1', $privPem); // built, but latest/download/ still names 1.0.0
file_put_contents("$gh/releases.atom", '<feed><entry><link href="https://github.com/o/r/releases/tag/server-list"/></entry>'
    . '<entry><link href="https://github.com/o/r/releases/tag/v1.0.0"/></entry><entry><link href="https://github.com/o/r/releases/tag/v2026.1222.1"/></entry></feed>');
check(mmi_feed_versions(mmi_base()) === ['2026.1222.1', '1.0.0'], 'feed versions, newest first: ' . json_encode(mmi_feed_versions(mmi_base())));
check(mmi_fetch_latest(mmi_base(), mmi_pubkey())['version'] === '2026.1222.1', 'the installer takes the newest server release');
unlink("$gh/releases.atom");
check(mmi_fetch_latest(mmi_base(), mmi_pubkey())['version'] === '1.0.0', 'without the feed: latest/download/ as before');

echo $fails === 0 ? "OK: $checks checks, 0 failed\n" : "FAILED: $fails of $checks checks\n";
exit($fails === 0 ? 0 : 1);

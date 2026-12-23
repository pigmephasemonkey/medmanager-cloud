<?php
// Tests for the WordPress plugin's own logic (wordpress/medmanager-cloud), WITHOUT WordPress: the few WordPress
// functions it calls are stubbed here. Checks the config file, the folder files (index.php shim + .htaccess), that the
// shim serves the bundled server without WordPress (PHP's built-in server; .htaccess itself is Apache's job and is
// not exercised), wp-config database parsing, and the update filters.
//   php tests/release/wordpress.php        (env MMCC_TEST_DSN / USER / PASS as tests/run.php)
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

$tmp = sys_get_temp_dir() . '/mmcc-wp-' . bin2hex(random_bytes(4));
$siteRoot = "$tmp/public_html";
mkdir("$siteRoot/wp-content/plugins", 0755, true);
mkdir("$siteRoot/wp-content/uploads", 0755, true);
$priv = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($priv, $privPem);
build_release($root, "$tmp/gh", '1.4.2', $privPem);
$z = new ZipArchive();
$z->open("$tmp/gh/download/v1.4.2/medmanager-cloud-wordpress-1.4.2.zip");
$z->extractTo("$siteRoot/wp-content/plugins");
$z->close();
$plugin = "$siteRoot/wp-content/plugins/medmanager-cloud";
check(is_file("$plugin/server/src/bootstrap.php") && is_file("$plugin/includes/class-mmcc-wp.php"), 'plugin zip layout');
check(str_contains(file_get_contents("$plugin/medmanager-cloud.php"), 'Version:           1.4.2')
    && str_contains(file_get_contents("$plugin/readme.txt"), 'Stable tag: 1.4.2'), 'version filled in');

// ---- WordPress stubs
define('ABSPATH', "$siteRoot/");
define('HOUR_IN_SECONDS', 3600);
$dsn = getenv('MMCC_TEST_DSN') ?: 'mysql:host=localhost;dbname=mmcc_test;charset=utf8mb4';
// DB_HOST and DB_NAME follow MMCC_TEST_DSN, so the suite also runs against a TCP-only database (GitHub's MariaDB service).
preg_match('/host=([^;]+)/', $dsn, $dh);
preg_match('/port=(\d+)/', $dsn, $dp);
preg_match('/dbname=([^;]+)/', $dsn, $dn);
define('DB_HOST', ($dh[1] ?? 'localhost') . (isset($dp[1]) ? ':' . $dp[1] : ''));
define('DB_NAME', $dn[1] ?? 'mmcc_test');
$wpDsn = 'mysql:host=' . ($dh[1] ?? 'localhost') . (isset($dp[1]) ? ';port=' . $dp[1] : '') . ';dbname=' . DB_NAME . ';charset=utf8mb4';
define('DB_USER', getenv('MMCC_TEST_USER') ?: 'mmcc');
define('DB_PASSWORD', getenv('MMCC_TEST_PASS') ?: 'testpw');
$GLOBALS['opts'] = [];
$GLOBALS['filters'] = [];
$GLOBALS['wpdb'] = new class {
    public $prefix = 'wp_';
    public function parse_db_host($h)
    {
        if (preg_match('#^(.*?):(/.+)$#', $h, $m)) {
            return [$m[1], null, $m[2], false];
        }
        if (preg_match('#^(.*?):(\d+)$#', $h, $m)) {
            return [$m[1], (int) $m[2], null, false];
        }
        return [$h, null, null, false];
    }
};
function get_option($k, $d = false) { return array_key_exists($k, $GLOBALS['opts']) ? $GLOBALS['opts'][$k] : $d; }
function update_option($k, $v, $a = null) { $GLOBALS['opts'][$k] = $v; return true; }
function add_option($k, $v) { if (!array_key_exists($k, $GLOBALS['opts'])) { $GLOBALS['opts'][$k] = $v; } return true; }
function delete_option($k) { unset($GLOBALS['opts'][$k]); return true; }
function home_url($p = '') { return 'https://example.test' . $p; }
function site_url($p = '') { return 'https://example.test' . $p; }
function get_home_path() { return ABSPATH; }
function wp_salt($s = '') { return 'salt'; }
function wp_upload_dir($t = null, $c = true) { return ['basedir' => ABSPATH . 'wp-content/uploads']; }
function wp_mkdir_p($d) { return is_dir($d) || mkdir($d, 0755, true); }
function wp_generate_password($n = 12, $s = true) { return substr(bin2hex(random_bytes($n)), 0, $n); }
function plugin_basename($f) { return 'medmanager-cloud/medmanager-cloud.php'; }
function add_action(...$a) { $GLOBALS['filters'][] = $a; }
function add_filter(...$a) { $GLOBALS['filters'][] = $a; }
function is_admin() { return false; }
function is_multisite() { return false; }
function register_activation_hook(...$a) {}
function register_deactivation_hook(...$a) {}
function wp_next_scheduled($h) { return $GLOBALS['opts']['cron:' . $h] ?? false; }
function wp_schedule_event($t, $r, $h) { $GLOBALS['opts']['cron:' . $h] = $r; return true; }
function wp_clear_scheduled_hook($h) { unset($GLOBALS['opts']['cron:' . $h]); }
function is_wp_error($x) { return $x instanceof WP_Error; }
function wp_die($m) { throw new RuntimeException('wp_die: ' . $m); }
function esc_html($s) { return htmlspecialchars((string) $s); }
function is_ssl() { return $GLOBALS['ssl'] ?? true; }
function wp_remote_get($url, $o = []) { $GLOBALS['remote'][] = $url; return $GLOBALS['remote_answer']; }
function wp_remote_retrieve_body($r) { return $r['body'] ?? ''; }
function wp_remote_retrieve_response_code($r) { return $r['response']['code'] ?? 0; }
class WP_Error { public function __construct(public $code = '', public $msg = '') {} public function get_error_message() { return $this->msg; } }

$_SERVER['DOCUMENT_ROOT'] = $siteRoot;
require "$plugin/medmanager-cloud.php";

// ---- activation, with a umask like Plesk's (027), which made the folder 0750 and the web server answer 403
$oldUmask = umask(027);
MMCC_WP::activate();
$cfgPath = MMCC_WP::config_path();
check($cfgPath === "$tmp/medmanager-cloud-wp-" . substr(hash('sha256', ABSPATH . 'salt'), 0, 12) . '.php' && get_option('mmcc_config_outside') === 1,
    'config outside the web root: ' . $cfgPath);
check((fileperms($cfgPath) & 0777) === 0600, 'config mode 0600');
$c = require $cfgPath;
check($c['dsn'] === $wpDsn && $c['user'] === DB_USER && $c['table_prefix'] === 'wp_mmcc_', 'WordPress database, prefix wp_mmcc_');
check(strlen($c['server_key']) === 43 && strlen($c['cron_key']) === 43 && strlen($c['move_key']) > 100, 'keys made');
check($c['public_url'] === 'https://example.test/mmcloud', 'public_url');
check(is_file("$siteRoot/mmcloud/index.php") && is_file("$siteRoot/mmcloud/.htaccess"), 'folder files written');
$modes = fn () => [fileperms("$siteRoot/mmcloud") & 0777, fileperms("$siteRoot/mmcloud/index.php") & 0777, fileperms("$siteRoot/mmcloud/.htaccess") & 0777];
clearstatcache();
check($modes() === [0755, 0644, 0644], 'folder 0755 and files 0644 despite umask 027: ' . implode(' ', array_map('decoct', $modes())));
chmod("$siteRoot/mmcloud", 0750);
chmod("$siteRoot/mmcloud/index.php", 0640);
check(MMCC_WP::ensure_folder() === true, 'ensure_folder on a 0750 folder succeeds');
clearstatcache();
check($modes() === [0755, 0644, 0644], 'ensure_folder repairs a 0750 folder (admin page load, update)');
umask($oldUmask);
$ht = file_get_contents("$siteRoot/mmcloud/.htaccess");
foreach (['RewriteEngine On', 'RewriteBase /mmcloud/', 'RewriteRule ^index\.php$ - [L]', 'RewriteRule ^v1/ index.php [L]', 'RewriteRule .* - [R=404,L]', 'HTTP_AUTHORIZATION'] as $line) {
    check(str_contains($ht, $line), ".htaccess has: $line");
}
check(get_option('cron:mmcc_cleanup') === 'hourly' && get_option('cron:mmcc_update_check') === 'twicedaily', 'WP-Cron hooks scheduled');
$keys = $c['server_key'];
MMCC_WP::activate(); // again: keys stay
check((require $cfgPath)['server_key'] === $keys, 'activating again keeps the keys');

// ---- the shim serves the server without WordPress
$proc = proc_open(sprintf('exec php -S 127.0.0.1:8097 -t %s %s', escapeshellarg($siteRoot), escapeshellarg("$siteRoot/mmcloud/index.php")),
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$tmp/srv.log", 'a'], 2 => ['file', "$tmp/srv.log", 'a']], $p);
register_shutdown_function(function () use ($proc, $tmp) {
    proc_terminate($proc);
    exec('rm -rf ' . escapeshellarg($tmp));
});
usleep(500000);
$srv = json_decode((string) @file_get_contents('http://127.0.0.1:8097/mmcloud/v1/server'), true);
check(($srv['release'] ?? '') === '1.4.2' && ($srv['url'] ?? '') === 'https://example.test/mmcloud' && ($srv['move'] ?? false) === true,
    'shim answers GET /mmcloud/v1/server: ' . json_encode($srv) . ' ' . @file_get_contents("$tmp/srv.log"));
$db = new PDO($dsn, DB_USER, DB_PASSWORD);
check(in_array('wp_mmcc_devices', $db->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN), true), 'tables made with the wp_mmcc_ prefix');

// ---- cleanup hook (WP-Cron) runs the server's cleanup
MMCC_WP::cron_cleanup();
check(is_array(get_option('mmcc_last_cleanup')['result'] ?? null), 'hourly cleanup ran: ' . json_encode(get_option('mmcc_last_cleanup')));

// ---- wp-config database forms
$GLOBALS['opts']['mmcc_db_mode'] = 'wordpress';
check(MMCC_WP::wordpress_db()['dsn'] === $wpDsn, 'DB_HOST from wp-config');
$GLOBALS['wpdb']->prefix = 'wp-weird-very-long-prefix_';
check(MMCC_WP::wordpress_db()['table_prefix'] === 'mmcc' . substr(hash('sha256', 'wp-weird-very-long-prefix_'), 0, 8) . '_',
    'unusable WordPress prefix: a prefix of the site\'s own, not a shared mmcc_ (PHP-13)');
$GLOBALS['wpdb']->prefix = 'wp_hardened_0123456789abcd_';
check(MMCC_WP::wordpress_db()['table_prefix'] === 'wp_hardened_0123456789abcd_mmcc_', 'a long WordPress prefix (27 characters) is kept');
check(MMCC_WP::ensure_config() === true && (require $cfgPath)['table_prefix'] === 'wp_mmcc_', 'an existing config keeps its table prefix');
$GLOBALS['wpdb']->prefix = 'wp_';

// ---- PHP-12: the address keeps its scheme, whatever the scheme of the admin page that loads
$GLOBALS['opts']['home'] = 'http://example.test';
unset($GLOBALS['opts']['mmcc_scheme']);
$GLOBALS['ssl'] = true;
check(MMCC_WP::server_url() === 'https://example.test/mmcloud', 'served over https: https address');
$GLOBALS['ssl'] = false;
check(MMCC_WP::server_url() === 'https://example.test/mmcloud' && str_contains(MMCC_WP::htaccess_code(), 'RewriteCond %{HTTPS} !=on'),
    'a later http page load keeps https');
unset($GLOBALS['opts']['mmcc_scheme']);
check(MMCC_WP::server_url() === 'http://example.test/mmcloud', 'an http-only site: http');
unset($GLOBALS['opts']['home'], $GLOBALS['opts']['mmcc_scheme']);
$GLOBALS['ssl'] = true;

// ---- PHP-15: after an update the server is checked
$GLOBALS['remote_answer'] = ['response' => ['code' => 500], 'body' => 'broken'];
MMCC_WP::after_upgrade(null, ['type' => 'plugin', 'plugins' => ['medmanager-cloud/medmanager-cloud.php']]);
check(str_contains((string) get_option('mmcc_update_error'), 'HTTP 500') && end($GLOBALS['remote']) === 'https://example.test/mmcloud/v1/server',
    'a server that fails after the update is reported: ' . get_option('mmcc_update_error'));
$GLOBALS['remote_answer'] = ['response' => ['code' => 200], 'body' => json_encode(['version' => '1.0.0', 'release' => MMCC_WP::version()])];
MMCC_WP::after_upgrade(null, ['type' => 'plugin', 'plugins' => ['medmanager-cloud/medmanager-cloud.php']]);
check(get_option('mmcc_update_error') === false, 'a later good check clears it');

// ---- folder rename and removal only touch the plugin's files
mkdir("$siteRoot/other");
file_put_contents("$siteRoot/other/index.php", '<?php echo "someone else";');
$GLOBALS['opts']['mmcc_folder'] = 'other';
check(is_wp_error(MMCC_WP::ensure_folder()), 'a folder that is not the plugin\'s is refused');
mkdir("$siteRoot/site2");
file_put_contents("$siteRoot/site2/index.html", 'a page');
$GLOBALS['opts']['mmcc_folder'] = 'site2';
check(is_wp_error(MMCC_WP::ensure_folder()) && !is_file("$siteRoot/site2/.htaccess"), 'a folder with other files is refused too (PHP-14)');
mkdir("$siteRoot/empty1");
$GLOBALS['opts']['mmcc_folder'] = 'empty1';
check(MMCC_WP::ensure_folder() === true && is_file("$siteRoot/empty1/index.php"), 'an empty folder is taken');
MMCC_WP::remove_folder('empty1');
MMCC_WP::remove_folder('other');
check(is_file("$siteRoot/other/index.php"), 'remove_folder leaves other folders alone');
$GLOBALS['opts']['mmcc_folder'] = 'mmcloud';
MMCC_WP::deactivate();
check(!is_dir("$siteRoot/mmcloud") && get_option('cron:mmcc_cleanup') === false, 'deactivation removes the folder and the timers');
MMCC_WP::activate();
check(is_file("$siteRoot/mmcloud/index.php"), 'activation writes it again');

// ---- config fallback when the folder above the site isn't writable
$GLOBALS['opts'] = [];
chmod($tmp, 0555);
$path = MMCC_WP::choose_config_path();
chmod($tmp, 0755);
if (posix_geteuid() !== 0) { // root can write anywhere, so this branch is only checked as a normal user
    check(str_contains($path[0], 'wp-content/uploads/medmanager-cloud-private/config-') && $path[1] === false, 'fallback config path');
    check(str_contains((string) @file_get_contents("$siteRoot/wp-content/uploads/medmanager-cloud-private/.htaccess"), 'Require all denied'), 'fallback folder denied');
}

// ---- update filters
$GLOBALS['opts']['mmcc_latest'] = ['at' => time(), 'latest' => json_decode((string) file_get_contents("$tmp/gh/download/v1.4.2/latest.json"), true), 'error' => ''];
$GLOBALS['opts']['mmcc_latest']['latest']['version'] = '1.5.0';
$info = MMCC_WP::update_info(false, [], 'medmanager-cloud/medmanager-cloud.php');
check(($info['version'] ?? '') === '1.5.0' && str_starts_with($info['package'], 'https://github.com/pigmephasemonkey/medmanager-cloud/releases/download/v1.5.0/'),
    'update_info offers the signed release ' . json_encode($info));
check(MMCC_WP::update_info(false, [], 'other/other.php') === false, 'update_info ignores other plugins');
check(MMCC_WP::pre_download(false, 'https://example.com/other.zip', null) === false, 'pre_download ignores other packages');
$GLOBALS['opts']['mmcc_auto_update_level'] = 'patch';
check(MMCC_WP::auto_update(true, (object) ['plugin' => 'medmanager-cloud/medmanager-cloud.php', 'new_version' => '1.5.0']) === false, 'auto update held back by level');
check(MMCC_WP::auto_update(true, (object) ['plugin' => 'medmanager-cloud/medmanager-cloud.php', 'new_version' => '1.4.3']) === true, 'auto update within level');
check(MMCC_WP::auto_update(false, (object) ['plugin' => 'medmanager-cloud/medmanager-cloud.php', 'new_version' => '1.4.3']) === false, 'auto update needs the WordPress toggle');
check(MMCC_WP::auto_update(true, (object) ['plugin' => 'medmanager-cloud/medmanager-cloud.php', 'new_version' => '2026.1220.1']) === false, 'patch level holds back the first date release');
$GLOBALS['opts']['mmcc_auto_update_level'] = 'minor';
check(MMCC_WP::auto_update(true, (object) ['plugin' => 'medmanager-cloud/medmanager-cloud.php', 'new_version' => '2026.1220.1']) === true, 'minor level moves to date numbering');

// ---- PHP-11: uninstall with "delete data" drops only the server's own tables
$db->exec('DROP TABLE IF EXISTS `wp_mmcc_tokens`');
$db->exec('CREATE TABLE `wp_mmcc_tokens` (id INT)'); // another program's table of the same name
$GLOBALS['opts']['mmcc_delete_data'] = 1;
$GLOBALS['opts']['mmcc_config_path'] = $cfgPath;
define('WP_UNINSTALL_PLUGIN', 'medmanager-cloud/medmanager-cloud.php');
@include "$plugin/uninstall.php";
$left = $db->query("SHOW TABLES LIKE 'wp\\_mmcc\\_%'")->fetchAll(PDO::FETCH_COLUMN);
check($left === ['wp_mmcc_tokens'], 'uninstall dropped the server tables and kept the foreign one: ' . implode(',', $left));
foreach ($db->query("SHOW TABLES LIKE 'wp\\_mmcc\\_%'")->fetchAll(PDO::FETCH_COLUMN) as $t) {
    $db->exec("DROP TABLE `$t`");
}
echo $fails === 0 ? "OK: $checks checks, 0 failed\n" : "FAILED: $fails of $checks checks\n";
exit($fails === 0 ? 0 : 1);

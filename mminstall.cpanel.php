<?php
/*
 * MedManager Cloud Connect server: one-file installer for cPanel hosting.
 *
 * 1. Upload this file to the folder of the site (or subdomain) that should run the server, e.g. public_html.
 * 2. Open https://<your site>/mminstall.cpanel.php in a browser.
 * 3. Paste a cPanel API token (cPanel > Security > Manage API Tokens > Create). Nothing happens before the token
 *    is accepted, and it is used for this run only: it is never written to disk.
 *
 * What it does, through cPanel's own HTTPS API (https://<host>:2083/execute/..., no shell commands):
 *   checks PHP and its extensions (and can switch the site's PHP version with MultiPHP), creates a database and a
 *   user with a long random password, downloads the latest signed release from GitHub and checks its signature,
 *   installs it into ~/medmanager-cloud/releases/<version>/, writes the docroot index.php + .htaccess, writes the
 *   config (~/medmanager-cloud-config.php, mode 0600) with new keys, adds two cron jobs (hourly cleanup, update
 *   check every 6 hours), checks GET /v1/server, shows the address for MedManager's Cloud Connect, and deletes
 *   itself. Running it again repairs an install and keeps the existing config, keys and database.
 *
 * Source: https://github.com/pigmephasemonkey/medmanager-cloud (README.md, Install).
 * This file is parsed by old PHP versions too (it has to tell them to switch), so it uses PHP 7.0 syntax only.
 */

define('MMI_BASE', 'https://github.com/pigmephasemonkey/medmanager-cloud/releases');
define('MMI_MIN_PHP', '8.1');
define('MMI_PUBLIC_KEY', <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAo1pwhR4bhK2vDRXMZ8Q2
+8PhfvkMQxQgD9RcW5aXSi3akynUuwZKBpmrQcfbVK1ZLBv0Yhqx6VFglChSfZj3
+LnFgOjT1qcsP/a+fYajL5JKuovpzayAC0jMRDD0wzqIHuar/FELEL8kv3xh6k39
urPNUaVyY897oOz9woz/b0RaVtLYujafGZ5/d+K39W8yKoPn0Vs8fgjabkis/hn4
cMh0zscy36tSBpAcWHDftb31NwEk5B577KlO2w84Za4+EFeBNg+5/pq1FxHNR8yA
JCZabatm7a4VCYJ9mDPEogP8h5g2tnd5FX/qTUZhDEsNPK5E83+1/uu1nnzhDDbm
ciCvvVys9XQjP7RfkVdxPFM0Qa4dpkabYXmSYjclJukZWF9KZOl2kB7COsP1uc4F
4BKSNKHUDUSgB37TtOIIE6ACPI4jy5GGh5Ahwj+jGrcoFzBdbb2v+9JILuv/dsm/
hp4j7GhFwYi7jFZtBe2nXdpBiJbzCn3IJFKrjWNgxR60KktDuK82mCgZQp39r16X
G6N3TO+QF7RJT8HdGQ8tGrF6tUOGeHKDNaxdPDavpFNg4l1OU22HMAhhLH9kHeBY
cAawlAFxfnOT1W+38q4+GRLkN1Exq7+13H1eT+kfgNUi+zkUzkeuNKMNaLf9gYvy
7lAq908oVNVzI6KhBDMyOpkCAwEAAQ==
-----END PUBLIC KEY-----
PEM
);

if (!defined('MMINSTALL_LIB')) {
    mmi_main();
}

// Tests (tests/release/installer.php) include this file as a library and point it at a fake cPanel API, a fake
// release folder and a test key through these MMI_TEST_* constants. A web request never defines them.
function mmi_base()
{
    return defined('MMI_TEST_BASE') ? MMI_TEST_BASE : MMI_BASE;
}

function mmi_pubkey()
{
    return defined('MMI_TEST_PUBLIC_KEY') ? MMI_TEST_PUBLIC_KEY : MMI_PUBLIC_KEY;
}

function mmi_scheme()
{
    return defined('MMI_TEST_SCHEME') ? MMI_TEST_SCHEME : 'https';
}

// ====================================================================== helpers

function h($s)
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function mmi_home()
{
    $home = getenv('HOME') ?: '';
    if ($home === '' && function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
        $pw = posix_getpwuid(posix_geteuid());
        $home = isset($pw['dir']) ? $pw['dir'] : '';
    }
    return rtrim((string) $home, '/');
}

/** Same rule as src/bootstrap.php configPath(). */
function mmi_config_path()
{
    $p = getenv('MMCC_CONFIG') ?: '';
    return $p !== '' ? $p : mmi_home() . '/medmanager-cloud-config.php';
}

function mmi_cpanel_user()
{
    if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
        $pw = posix_getpwuid(posix_geteuid());
        if (!empty($pw['name'])) {
            return $pw['name'];
        }
    }
    $u = get_current_user();
    return $u !== '' ? $u : basename(mmi_home());
}

function mmi_b64u($bin)
{
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function mmi_random_password($len)
{
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    $out = '';
    for ($i = 0; $i < $len; $i++) {
        $out .= $chars[random_int(0, strlen($chars) - 1)];
    }
    return $out;
}

function mmi_site_host()
{
    $host = isset($_SERVER['HTTP_HOST']) ? (string) $_SERVER['HTTP_HOST'] : '';
    $host = strtolower(defined('MMI_TEST_SCHEME') ? $host : preg_replace('/:\d+$/', '', $host)); // tests keep the port
    return preg_match('/^[a-z0-9.-]{1,253}(:\d{1,5})?$/', $host) ? $host : '';
}

function mmi_is_https()
{
    return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https')
        || (isset($_SERVER['SERVER_PORT']) && (string) $_SERVER['SERVER_PORT'] === '443');
}

/** URL path of the folder this file is in, "/" or "/sub/dir". */
function mmi_url_dir()
{
    $d = str_replace('\\', '/', dirname(isset($_SERVER['SCRIPT_NAME']) ? (string) $_SERVER['SCRIPT_NAME'] : '/'));
    return $d === '.' || $d === '' ? '/' : $d;
}

/**
 * HTTP request. $o: method, headers (list), verify (bool, default true), timeout, max (bytes), https_only.
 * @return array [status, body] (status 0 and an error text on a connection failure)
 */
function mmi_http($url, array $o = array())
{
    $verify = isset($o['verify']) ? $o['verify'] : true;
    $max = isset($o['max']) ? $o['max'] : 1048576;
    $timeout = isset($o['timeout']) ? $o['timeout'] : 60;
    $headers = isset($o['headers']) ? $o['headers'] : array();
    $headers[] = 'User-Agent: MedManager-Cloud-Installer';
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $buf = '';
        $tooBig = false;
        $protos = CURLPROTO_HTTPS | (preg_match('#^http://(127\.0\.0\.1|localhost)[:/]#', $url) ? CURLPROTO_HTTP : 0);
        curl_setopt_array($ch, array(
            CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5,
            CURLOPT_PROTOCOLS => $protos, CURLOPT_REDIR_PROTOCOLS => $protos,
            CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => $timeout, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_SSL_VERIFYPEER => $verify, CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
            CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$buf, &$tooBig, $max) {
                if (strlen($buf) + strlen($chunk) > $max) {
                    $tooBig = true;
                    return 0;
                }
                $buf .= $chunk;
                return strlen($chunk);
            },
        ));
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        if (PHP_VERSION_ID < 80000) {
            curl_close($ch);
        }
        if ($tooBig) {
            return array(0, 'answer too large');
        }
        return $ok === false ? array(0, $err) : array($status, $buf);
    }
    $ctx = stream_context_create(array(
        'http' => array('method' => 'GET', 'header' => implode("\r\n", $headers), 'follow_location' => 1, 'max_redirects' => 5,
            'timeout' => $timeout, 'ignore_errors' => true),
        'ssl' => array('verify_peer' => $verify, 'verify_peer_name' => $verify, 'allow_self_signed' => !$verify),
    ));
    $fh = @fopen($url, 'rb', false, $ctx);
    if ($fh === false) {
        $e = error_get_last();
        return array(0, $e ? $e['message'] : 'connection failed');
    }
    $buf = (string) stream_get_contents($fh, $max + 1);
    $meta = stream_get_meta_data($fh);
    fclose($fh);
    $status = 0;
    foreach ((array) (isset($meta['wrapper_data']) ? $meta['wrapper_data'] : array()) as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $line, $m)) {
            $status = (int) $m[1];
        }
    }
    return strlen($buf) > $max ? array(0, 'answer too large') : array($status, $buf);
}

// ====================================================================== cPanel API

class MmiApiError extends Exception
{
}

/**
 * cPanel's API on this server. The token travels only to this server's own port 2083: first by the server's host
 * name and the site's name with a checked certificate, then over the loopback address (127.0.0.1, where the
 * certificate can't name the address; the request never leaves the machine).
 */
class MmiCpanel
{
    public $user;
    private $token;
    public $base = null;
    private $verify = true;

    public function __construct($user, $token)
    {
        $this->user = $user;
        $this->token = $token;
    }

    private function candidates()
    {
        if (defined('MMI_TEST_API')) {
            return array(array(MMI_TEST_API, true));
        }
        $c = array();
        $hn = gethostname();
        if ($hn && strpos($hn, '.') !== false) {
            $c[] = array('https://' . $hn . ':2083', true);
        }
        if (mmi_site_host() !== '') {
            $c[] = array('https://' . mmi_site_host() . ':2083', true);
        }
        $c[] = array('https://127.0.0.1:2083', false);
        return $c;
    }

    private function get($path)
    {
        $h = array('Authorization: cpanel ' . $this->user . ':' . $this->token, 'Accept: application/json');
        if ($this->base !== null) {
            return mmi_http($this->base . $path, array('headers' => $h, 'verify' => $this->verify, 'timeout' => 90));
        }
        $errs = array();
        foreach ($this->candidates() as $cand) {
            list($status, $body) = mmi_http($cand[0] . $path, array('headers' => $h, 'verify' => $cand[1], 'timeout' => 90));
            if ($status === 0) {
                $errs[] = $cand[0] . ': ' . $body;
                continue;
            }
            $this->base = $cand[0];
            $this->verify = $cand[1];
            return array($status, $body);
        }
        throw new MmiApiError("cPanel's API on port 2083 could not be reached (" . implode('; ', $errs) . ').');
    }

    /** UAPI: /execute/Module/function. @return mixed result.data */
    public function uapi($module, $func, array $args = array())
    {
        list($status, $body) = $this->get('/execute/' . rawurlencode($module) . '/' . rawurlencode($func)
            . ($args ? '?' . http_build_query($args, '', '&', PHP_QUERY_RFC3986) : ''));
        if ($status === 401 || $status === 403) {
            throw new MmiApiError('cPanel did not accept the user name and API token.', 401);
        }
        $j = json_decode($body, true);
        if (!is_array($j)) {
            throw new MmiApiError("$module::$func: cPanel answered HTTP $status without JSON.");
        }
        $r = isset($j['result']) && is_array($j['result']) ? $j['result'] : $j; // UAPI envelope: {"result": {...}}
        if (empty($r['status'])) {
            $e = isset($r['errors']) && is_array($r['errors']) ? implode(' ', $r['errors']) : 'failed';
            throw new MmiApiError("$module::$func: $e");
        }
        return isset($r['data']) ? $r['data'] : null;
    }

    /** cPanel API 2 (for Cron, which has no UAPI call): /json-api/cpanel. @return array cpanelresult.data */
    public function api2($module, $func, array $args = array())
    {
        $q = array('cpanel_jsonapi_user' => $this->user, 'cpanel_jsonapi_apiversion' => '2',
            'cpanel_jsonapi_module' => $module, 'cpanel_jsonapi_func' => $func) + $args;
        list($status, $body) = $this->get('/json-api/cpanel?' . http_build_query($q, '', '&', PHP_QUERY_RFC3986));
        if ($status === 401 || $status === 403) {
            throw new MmiApiError('cPanel did not accept the user name and API token.', 401);
        }
        $j = json_decode($body, true);
        $r = isset($j['cpanelresult']) ? $j['cpanelresult'] : null;
        if (!is_array($r)) {
            throw new MmiApiError("$module::$func (API 2): cPanel answered HTTP $status without JSON.");
        }
        if (isset($r['error']) && $r['error'] !== '' || (isset($r['event']['result']) && (int) $r['event']['result'] !== 1)) {
            throw new MmiApiError("$module::$func (API 2): " . (isset($r['error']) ? $r['error'] : 'failed'));
        }
        return isset($r['data']) && is_array($r['data']) ? $r['data'] : array();
    }
}

// ====================================================================== checks

/** @return array list of [ok(bool|null for a warning), label, help] */
function mmi_checks($target)
{
    $out = array();
    $phpOk = version_compare(PHP_VERSION, MMI_MIN_PHP, '>=');
    $out['php'] = array($phpOk, 'PHP ' . MMI_MIN_PHP . ' or later (this site runs ' . PHP_VERSION . ')', '');
    $ext = array(
        'pdo_mysql' => extension_loaded('pdo_mysql'),
        'openssl' => extension_loaded('openssl'),
        'json' => function_exists('json_encode'),
        'zip or phar' => class_exists('ZipArchive') || class_exists('PharData'),
        'curl or allow_url_fopen' => function_exists('curl_init') || filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN),
    );
    foreach ($ext as $name => $ok) {
        $out['ext:' . $name] = array($ok, "PHP extension: $name", '');
    }
    $out['ext:tokenizer'] = array(function_exists('token_get_all') ? true : null, 'PHP extension: tokenizer (recommended: lets updates syntax-check a release before switching)', '');
    $home = mmi_home();
    $out['home'] = array($home !== '' && is_dir($home) && is_writable($home), 'Home folder writable (' . ($home !== '' ? $home : 'unknown') . ')',
        'The release files and the config go in your home folder, outside the web root.');
    $parent = is_dir($target) ? $target : dirname($target);
    $out['target'] = array(is_dir($parent) && is_writable($parent), 'Install folder writable (' . $target . ')', '');
    $out['https'] = array(mmi_is_https() ? true : null, 'This page was opened over HTTPS',
        'MedManager needs an HTTPS address. Turn on SSL for this site (cPanel > Security > SSL/TLS Status, AutoSSL) and open this page with https://.');
    return $out;
}

function mmi_checks_ok(array $checks)
{
    foreach ($checks as $c) {
        if ($c[0] === false) {
            return false;
        }
    }
    return true;
}

/** Folder entries that don't count as "this folder has other content". */
function mmi_folder_is_free($dir)
{
    foreach (scandir($dir) ?: array() as $e) {
        if (in_array($e, array('.', '..', basename(__FILE__), 'cgi-bin', '.well-known', '.user.ini', 'php.ini', 'error_log'), true)) {
            continue;
        }
        if ($e === '.htaccess' && trim(mmi_cpanel_blocks((string) @file_get_contents("$dir/.htaccess"), true)) === '') {
            continue; // only cPanel's own PHP handler lines
        }
        if (in_array($e, array('index.php'), true) && strpos((string) @file_get_contents("$dir/$e"), 'MedManager Cloud Connect server') !== false) {
            continue; // ours, from an earlier run
        }
        return false;
    }
    return true;
}

/**
 * cPanel writes its own blocks into .htaccess (MultiPHP's "php -- BEGIN cPanel-generated handler" and others).
 * Returns those blocks, or with $rest the file without them.
 */
function mmi_cpanel_blocks($htaccess, $rest = false)
{
    $re = '/^# (php -- )?BEGIN (cPanel-generated|[^\n]*cPanel)[^\n]*\n.*?^# (php -- )?END[^\n]*\n?/ms';
    if ($rest) {
        $s = preg_replace($re, '', $htaccess);
        return preg_replace('/^# MedManager Cloud Connect server.*$/ms', '', (string) $s);
    }
    return preg_match_all($re, $htaccess, $m) ? implode("\n", $m[0]) . "\n" : '';
}

/**
 * The site-folder .htaccess answers 404 for everything but /v1/. When the server goes into the installer's own folder,
 * the installer must stay reachable until it has finished (its "Check again" posts back to it; it deletes itself once
 * the server answers), so its name is let through before the catch-all.
 */
function mmi_keep_installer($ht)
{
    $rule = "RewriteRule ^mminstall\\.cpanel\\.php$ - [L]\n";
    $pos = strpos($ht, 'RewriteRule .* - [R=404,L]');
    return $pos === false || strpos($ht, $rule) !== false ? $ht : substr($ht, 0, $pos) . $rule . substr($ht, $pos);
}

/** PHP binary for cron jobs: the same PHP version as this site, else the system's php. */
function mmi_php_binary()
{
    $xy = PHP_MAJOR_VERSION . PHP_MINOR_VERSION;
    foreach (array("/opt/cpanel/ea-php$xy/root/usr/bin/php", "/opt/alt/php$xy/usr/bin/php", '/usr/local/bin/php', '/usr/bin/php') as $p) {
        if (@is_file($p)) {
            return $p;
        }
    }
    return '/usr/local/bin/php';
}

// ====================================================================== release download (before any release code is trusted)

/**
 * The newest signed server release, picked by version from the release feed (releases.atom; tags v<version> only, so
 * the server-list release and GitHub's "Latest" mark don't matter), as src/Release.php fetchLatest() does. Falls back
 * to latest/download/ when the feed can't be read or none of its newest three releases has a good latest.json.
 * @return array parsed, signature-checked latest.json
 */
function mmi_fetch_latest($base, $pem)
{
    $base = rtrim($base, '/');
    foreach (array_slice(mmi_feed_versions($base), 0, 3) as $v) {
        try {
            $j = mmi_fetch_signed("$base/download/v$v", $pem);
            if ($j['version'] === $v) {
                return $j;
            }
        } catch (Exception $e) {
            // the next one, then latest/download/
        }
    }
    return mmi_fetch_signed("$base/latest/download", $pem);
}

/** Server release versions named in the release feed, newest first (array() when it can't be read). */
function mmi_feed_versions($base)
{
    $url = substr($base, -9) === '/releases' ? "$base.atom" : "$base/releases.atom";
    list($st, $atom) = mmi_http($url, array('max' => 1048576, 'timeout' => 30));
    if ($st !== 200 || !preg_match_all('#/releases/tag/v([0-9.]{5,20})["<?\#]#', $atom, $m)) {
        return array();
    }
    $vs = array();
    foreach (array_unique($m[1]) as $v) {
        if (preg_match('/^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/D', $v)) {
            $vs[] = $v;
        }
    }
    usort($vs, function ($a, $b) {
        return version_compare($b, $a);
    });
    return $vs;
}

/** latest.json from one folder of release assets, signature checked. */
function mmi_fetch_signed($dir, $pem)
{
    list($s1, $raw) = mmi_http("$dir/latest.json", array('max' => 65536, 'timeout' => 30));
    list($s2, $sig) = mmi_http("$dir/latest.json.sig", array('max' => 4096, 'timeout' => 30));
    if ($s1 !== 200 || $s2 !== 200) {
        throw new RuntimeException("could not download latest.json from GitHub (HTTP $s1 / $s2): " . ($s1 === 0 ? $raw : ($s2 === 0 ? $sig : '')));
    }
    $bin = base64_decode(trim($sig), true);
    $key = openssl_pkey_get_public($pem);
    if ($bin === false || $key === false || openssl_verify($raw, $bin, $key, OPENSSL_ALGO_SHA256) !== 1) {
        throw new RuntimeException('latest.json: the signature check failed, so nothing was installed.');
    }
    $j = json_decode($raw, true);
    if (!is_array($j) || !isset($j['version']) || !is_string($j['version'])
        || !preg_match('/^\d{1,6}\.\d{1,6}\.\d{1,6}$/D', $j['version']) || empty($j['assets'])) {
        throw new RuntimeException('latest.json: bad format');
    }
    return $j;
}

/** Downloads the PHP zip of $latest to $dest and checks its size and SHA-256. @return array the asset entry */
function mmi_download_php_zip($base, array $latest, $dest)
{
    $asset = null;
    foreach ($latest['assets'] as $a) {
        if (isset($a['kind']) && $a['kind'] === 'php') {
            $asset = $a;
        }
    }
    if (!$asset || !preg_match('/^[A-Za-z0-9._-]+$/', (string) $asset['name']) || !preg_match('/^[0-9a-f]{64}$/', (string) $asset['sha256'])) {
        throw new RuntimeException('latest.json has no PHP release');
    }
    list($st, $data) = mmi_http(rtrim($base, '/') . '/download/v' . $latest['version'] . '/' . $asset['name'], array('max' => 33554432, 'timeout' => 300));
    if ($st !== 200) {
        throw new RuntimeException('could not download ' . $asset['name'] . " (HTTP $st)");
    }
    if (strlen($data) !== (int) $asset['size'] || !hash_equals($asset['sha256'], hash('sha256', $data))) {
        throw new RuntimeException($asset['name'] . ': size or SHA-256 does not match the signed latest.json');
    }
    if (@file_put_contents($dest, $data) !== strlen($data)) {
        throw new RuntimeException("cannot write $dest");
    }
    return $asset;
}

/** Reads one file from a (checked) zip. */
function mmi_zip_read($zip, $name)
{
    if (class_exists('ZipArchive')) {
        $z = new ZipArchive();
        if ($z->open($zip) === true) {
            $s = $z->getFromName($name);
            $z->close();
            if ($s !== false) {
                return $s;
            }
        }
    } elseif (class_exists('PharData')) {
        $s = @file_get_contents('phar://' . (realpath($zip) ?: $zip) . '/' . $name);
        if ($s !== false) {
            return $s;
        }
    }
    throw new RuntimeException("cannot read $name from the release zip");
}

/**
 * Installs the release named in $latest into $home/releases/ and switches to it (no smoke check here).
 * Loads src/Release.php from the zip only after the zip matched the signed SHA-256.
 */
function mmi_install_release($home, array $latest, $base)
{
    $v = $latest['version'];
    if (!is_dir("$home/releases") && !@mkdir("$home/releases", 0755, true)) {
        throw new RuntimeException("cannot create $home/releases");
    }
    if (!class_exists('MmCloud\\Release', false) || !is_dir("$home/releases/$v")) {
        $zip = "$home/releases/.download-" . bin2hex(random_bytes(4)) . '.zip';
        try {
            mmi_download_php_zip($base, $latest, $zip);
            if (!class_exists('MmCloud\\Release', false)) {
                $lib = "$home/releases/.release-lib-" . bin2hex(random_bytes(4)) . '.php';
                file_put_contents($lib, mmi_zip_read($zip, "medmanager-cloud-$v/src/Release.php"));
                require $lib;
                @unlink($lib);
            }
            if (is_dir("$home/releases/$v") && \MmCloud\Release::current($home) !== $v) {
                \MmCloud\Release::removeTree("$home/releases/$v");
            }
            if (!is_dir("$home/releases/$v")) {
                \MmCloud\Release::unpack($zip, "$home/releases/$v", "medmanager-cloud-$v");
            }
        } finally {
            @unlink($zip);
        }
    }
    \MmCloud\Release::check("$home/releases/$v", $v);
    \MmCloud\Release::point($home, $v);
    \MmCloud\Release::writeEntryShims($home);
}

// ====================================================================== the install

/** Picks free database and user names within cPanel's prefix and length limits. */
function mmi_db_names(array $restr, array $existingDbs)
{
    $prefix = isset($restr['prefix']) && is_string($restr['prefix']) ? $restr['prefix'] : '';
    if ($prefix !== '' && substr($prefix, -1) !== '_') {
        $prefix .= '_';
    }
    $maxDb = isset($restr['max_database_name_length']) ? (int) $restr['max_database_name_length'] : 64;
    $maxUser = isset($restr['max_username_length']) ? (int) $restr['max_username_length'] : 16;
    $pick = function ($max, $taken) use ($prefix) {
        foreach (array('', '1', '2', '3', '4', '5', '6', '7', '8', '9') as $suffix) {
            $room = $max - strlen($prefix) - strlen($suffix);
            if ($room < 1) {
                break;
            }
            $name = $prefix . substr('mmcloud', 0, $room) . $suffix;
            if (!in_array($name, $taken, true)) {
                return $name;
            }
        }
        throw new RuntimeException('no free name for the database or user within cPanel\'s length limits');
    };
    $users = array();
    foreach ($existingDbs as $d) {
        foreach ((array) (isset($d['users']) ? $d['users'] : array()) as $u) {
            $users[] = $u;
        }
    }
    $dbNames = array();
    foreach ($existingDbs as $d) {
        $dbNames[] = isset($d['database']) ? $d['database'] : '';
    }
    return array($pick($maxDb, $dbNames), $pick($maxUser, $users));
}

/** P-256 private key, base64url PKCS#8 DER (config move_key), or '' if this PHP's OpenSSL can't make one. */
function mmi_move_key()
{
    $k = @openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'));
    if ($k === false || !openssl_pkey_export($k, $pem) || strpos($pem, 'BEGIN PRIVATE KEY') === false) {
        return '';
    }
    return mmi_b64u(base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem)));
}

function mmi_write_config($path, array $c)
{
    $code = "<?php\n// MedManager Cloud Connect server config, written by mminstall.cpanel.php on " . gmdate('Y-m-d H:i') . " UTC.\n"
        . "// Keep a copy of server_key somewhere safe: without it, stored recovery backups can't be opened.\n"
        . "// auto_update / auto_update_level: what update.php installs by itself. Releases are numbered by date (yyyy.Mdd.N);\n"
        . "// 'minor' or 'major': every newer release; 'patch': only later builds of the installed day's release (same yyyy.Mdd).\n"
        . 'return ' . var_export($c, true) . ";\n";
    $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
    $old = umask(0077);
    $ok = @file_put_contents($tmp, $code) === strlen($code);
    umask($old);
    if (!$ok || !@chmod($tmp, 0600) || !@rename($tmp, $path)) {
        @unlink($tmp);
        throw new RuntimeException("cannot write the config file $path");
    }
}

/**
 * Runs the install. @return array [log lines, result info]; throws on a step that can't go on.
 * $opt: folder ('' = this folder), auto_update (bool), level.
 */
function mmi_install(MmiCpanel $cp, array $opt, array &$log)
{
    @set_time_limit(600);
    $home = mmi_home();
    $app = $home . '/medmanager-cloud';
    $host = mmi_site_host();
    $folder = $opt['folder'];
    $target = $folder === '' ? __DIR__ : __DIR__ . '/' . $folder;
    $urlDir = rtrim(mmi_url_dir(), '/') . ($folder === '' ? '' : '/' . $folder);
    $publicUrl = mmi_scheme() . '://' . $host . $urlDir;
    $info = array('public_url' => $publicUrl, 'server_key' => null);

    // 1. config: an existing one keeps its database and keys
    $cfgPath = mmi_config_path();
    $cfg = is_file($cfgPath) ? (require $cfgPath) : null;
    if (is_array($cfg) && !empty($cfg['dsn']) && !empty($cfg['server_key'])) {
        $log[] = array(true, "Existing config kept: $cfgPath (its database and keys are unchanged).");
    } else {
        $restr = (array) $cp->uapi('Mysql', 'get_restrictions');
        $dbs = (array) $cp->uapi('Mysql', 'list_databases');
        list($db, $user) = mmi_db_names($restr, $dbs);
        $pass = mmi_random_password(40);
        $cp->uapi('Mysql', 'create_database', array('name' => $db));
        $log[] = array(true, "Database created: $db");
        try {
            $cp->uapi('Mysql', 'create_user', array('name' => $user, 'password' => $pass));
        } catch (MmiApiError $e) {
            if (stripos($e->getMessage(), 'exist') === false) {
                throw $e;
            }
            $user = substr($user, 0, -3) . substr(bin2hex(random_bytes(2)), 0, 3);
            $cp->uapi('Mysql', 'create_user', array('name' => $user, 'password' => $pass));
        }
        $cp->uapi('Mysql', 'set_privileges_on_database', array('user' => $user, 'database' => $db, 'privileges' => 'ALL PRIVILEGES'));
        $log[] = array(true, "Database user created with a 40-character random password and all privileges on $db: $user");
        $cfg = array('dsn' => "mysql:host=localhost;dbname=$db;charset=utf8mb4", 'user' => $user, 'pass' => $pass,
            'server_key' => mmi_b64u(random_bytes(32)), 'cron_key' => mmi_b64u(random_bytes(32)));
        $info['server_key'] = $cfg['server_key'];
    }
    if (empty($cfg['cron_key'])) {
        $cfg['cron_key'] = mmi_b64u(random_bytes(32));
    }
    if (empty($cfg['move_key'])) {
        $mk = mmi_move_key();
        if ($mk !== '') {
            $cfg['move_key'] = $mk;
        } else {
            $log[] = array(null, "No move_key: this PHP's OpenSSL could not make a P-256 key in PKCS#8 form. Groups can't move to or from this server until one is added (README).");
        }
    }
    $cfg['public_url'] = $publicUrl;
    $cfg['auto_update'] = (bool) $opt['auto_update'];
    $cfg['auto_update_level'] = $opt['level'];
    mmi_write_config($cfgPath, $cfg);
    $log[] = array(true, "Config written (mode 0600): $cfgPath");

    // 2. database reachable with those details
    try {
        new PDO($cfg['dsn'], $cfg['user'], $cfg['pass'], array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 10));
    } catch (PDOException $e) {
        throw new RuntimeException('The database can\'t be reached with the config\'s details: ' . $e->getMessage());
    }

    // 3. release
    $latest = mmi_fetch_latest(mmi_base(), mmi_pubkey());
    if (isset($latest['min_php']) && version_compare(PHP_VERSION, $latest['min_php'], '<')) {
        throw new RuntimeException("Release {$latest['version']} needs PHP {$latest['min_php']}; this site runs " . PHP_VERSION . '.');
    }
    $log[] = array(true, "Release {$latest['version']}: signature checked.");
    if (!is_dir($app) && !@mkdir($app, 0755, true)) {
        throw new RuntimeException("cannot create $app");
    }
    mmi_install_release($app, $latest, mmi_base());
    $log[] = array(true, "Installed into $app/releases/{$latest['version']}/ (SHA-256 checked).");
    require_once "$app/releases/{$latest['version']}/src/bootstrap.php";
    if (\MmCloud\configPath() !== $cfgPath) {
        $log[] = array(null, 'The server reads its config from ' . \MmCloud\configPath() . ", not $cfgPath. Check MMCC_CONFIG.");
    }

    // 4. docroot shim
    if (!is_dir($target) && !@mkdir($target, 0755)) {
        throw new RuntimeException("cannot create $target");
    }
    $oldHt = (string) @file_get_contents("$target/.htaccess");
    $ht = mmi_cpanel_blocks($oldHt) . \MmCloud\Release::docrootHtaccess($urlDir === '' ? '/' : $urlDir, mmi_is_https());
    if ($opt['folder'] === '') {
        $ht = mmi_keep_installer($ht); // this installer lives in the same folder: "Check again" must still reach it
    }
    \MmCloud\Release::writeFile("$target/index.php", \MmCloud\Release::docrootIndex($app), 0644);
    \MmCloud\Release::writeFile("$target/.htaccess", $ht, 0644);
    $log[] = array(true, "Site files written: $target/index.php and .htaccess (only /v1/ is answered).");

    // 5. cron
    $php = mmi_php_binary();
    $lines = array(
        'cron' => array(random_int(0, 59), '*', "$php $app/cron.php >/dev/null"),
        'update' => array(random_int(0, 59), implode(',', range($h = random_int(0, 5), 23, 6)), "$php $app/update.php"),
    );
    $info['cron'] = array();
    $existing = '';
    try {
        foreach ($cp->api2('Cron', 'listcron') as $row) {
            $existing .= (isset($row['command']) ? $row['command'] : '') . "\n";
        }
    } catch (Exception $e) {
        // listing is only for not adding the same job twice
    }
    foreach ($lines as $name => $l) {
        $text = "{$l[0]} {$l[1]} * * * {$l[2]}";
        $info['cron'][] = $text;
        if (strpos($existing, "$app/$name.php") !== false) {
            $log[] = array(true, "Cron job for $name.php exists already.");
            continue;
        }
        try {
            $cp->api2('Cron', 'add_line', array('command' => $l[2], 'minute' => (string) $l[0], 'hour' => $l[1], 'day' => '*', 'month' => '*', 'weekday' => '*'));
            $log[] = array(true, "Cron job added: $text");
        } catch (Exception $e) {
            $log[] = array(false, "Cron job NOT added (" . $e->getMessage() . "). Add it in cPanel > Advanced > Cron Jobs: $text");
        }
    }

    // 6. smoke check
    $err = \MmCloud\Release::smoke($publicUrl, $latest['version'], 2);
    $info['smoke'] = $err;
    $log[] = $err === null ? array(true, "GET $publicUrl/v1/server answers.") : array(false, "GET $publicUrl/v1/server failed: $err");
    return $info;
}

// ====================================================================== page

function mmi_page($title, $body)
{
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<meta name="robots" content="noindex"><title>' . h($title) . '</title><style>'
        . 'body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;color:#1d2327;background:#fff}'
        . 'h1{font-size:1.5rem}input[type=text],input[type=password],select{font:inherit;padding:.4rem;width:100%;box-sizing:border-box}'
        . 'label{display:block;margin:.8rem 0 .2rem;font-weight:600}button{font:inherit;padding:.5rem 1.2rem;margin:1rem .5rem 0 0;cursor:pointer}'
        . 'ul.c{list-style:none;padding:0}ul.c li{margin:.3rem 0}.ok:before{content:"\2713  ";color:#1a7f37}.bad:before{content:"\2717  ";color:#c0392b}'
        . '.warn:before{content:"!  ";color:#b7791f;font-weight:700}.box{border:2px solid #c0392b;padding:1rem;margin:1rem 0;background:#fff8f6}'
        . '.addr{font-size:1.3rem;font-weight:700;word-break:break-all}code,.key{font-family:ui-monospace,monospace;word-break:break-all}'
        . 'small{color:#50575e}@media (prefers-color-scheme:dark){body{background:#1d2327;color:#f0f0f1}.box{background:#3a2420}small{color:#a7aaad}}'
        . '</style></head><body><h1>' . h($title) . '</h1>' . $body . '</body></html>';
    exit;
}

function mmi_hidden(array $f)
{
    $s = '';
    foreach ($f as $k => $v) {
        $s .= '<input type="hidden" name="' . h($k) . '" value="' . h($v) . '">';
    }
    return $s;
}

function mmi_list(array $items)
{
    $s = '<ul class="c">';
    foreach ($items as $it) {
        $cls = $it[0] === true ? 'ok' : ($it[0] === false ? 'bad' : 'warn');
        $s .= '<li class="' . $cls . '">' . h($it[1]) . (isset($it[2]) && $it[2] !== '' && $it[0] !== true ? '<br><small>' . h($it[2]) . '</small>' : '') . '</li>';
    }
    return $s . '</ul>';
}

/**
 * The token between pages: the pages carry it only encrypted (AES-256-GCM), and the key is in an HttpOnly cookie, so
 * neither the HTML (form restore, "save page") nor the server's disk ever holds it in the clear.
 */
function mmi_seal(array $v, &$keyOut = null)
{
    $key = random_bytes(32);
    $keyOut = mmi_b64u($key);
    $nonce = random_bytes(12);
    $ct = openssl_encrypt(json_encode($v), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    if ($ct === false) {
        return null;
    }
    mmi_cookie($keyOut);
    return mmi_b64u($nonce . $ct . $tag);
}

/** @return array|null what mmi_seal() sealed, with this browser's cookie */
function mmi_unseal($sealed)
{
    $key = base64_decode(strtr(isset($_COOKIE['mmi_k']) ? (string) $_COOKIE['mmi_k'] : '', '-_', '+/'), true);
    $raw = base64_decode(strtr((string) $sealed, '-_', '+/'), true);
    if ($key === false || strlen($key) !== 32 || $raw === false || strlen($raw) < 29) {
        return null;
    }
    $plain = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16));
    $v = $plain === false ? null : json_decode($plain, true);
    return is_array($v) ? $v : null;
}

function mmi_unseal_end()
{
    mmi_cookie('');
}

/** The key cookie (written by hand: setcookie() takes SameSite only from PHP 7.3, and this page runs on older PHP too). */
function mmi_cookie($value)
{
    if (headers_sent()) {
        return;
    }
    $path = preg_replace('#[^A-Za-z0-9/._~-]#', '', mmi_url_dir());
    header('Set-Cookie: mmi_k=' . $value . '; Path=' . ($path === '' ? '/' : $path) . '; HttpOnly; SameSite=Strict'
        . ($value === '' ? '; Max-Age=0' : '') . (mmi_is_https() ? '; Secure' : ''), false);
}

function mmi_form($user, $err)
{
    $b = $err !== '' ? '<p class="box">' . h($err) . '</p>' : '';
    $b .= '<p>This sets up the MedManager Cloud Connect sync server on this site. It needs a cPanel API token: in cPanel open '
        . '<b>Security &gt; Manage API Tokens</b>, choose <b>Create</b>, give it a name (e.g. "mminstall") and an expiry date, and copy the token. '
        . 'The token is used for this run only and is never saved (between the installer\'s pages it travels encrypted, with the key in a cookie). You can revoke it afterwards.</p>'
        . '<form method="post" autocomplete="off"><input type="hidden" name="step" value="check">'
        . '<label for="u">cPanel user name</label><input type="text" id="u" name="cpuser" value="' . h($user) . '" required>'
        . '<label for="t">cPanel API token</label><input type="password" id="t" name="token" required>'
        . '<button type="submit">Continue</button></form>';
    mmi_page('MedManager Cloud: install', $b);
}

function mmi_main()
{
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "Open this file in a browser, on the site it should install the server into.\n");
        exit(1);
    }
    $post = $_SERVER['REQUEST_METHOD'] === 'POST';
    if (!$post) {
        mmi_form('', ''); // no user name filled in: anyone who opens a left-over installer would see it
    }
    if (isset($_POST['token'])) { // the token form
        $user = isset($_POST['cpuser']) ? trim((string) $_POST['cpuser']) : '';
        $token = trim((string) $_POST['token']);
    } else { // a later page: the sealed token and this browser's cookie
        $s = mmi_unseal(isset($_POST['s']) ? $_POST['s'] : '');
        if ($s === null || !is_string(isset($s['u']) ? $s['u'] : null) || !is_string(isset($s['t']) ? $s['t'] : null)) {
            mmi_form('', 'Enter the cPanel user name and API token again (the installer\'s page was opened anew or its cookie is gone).');
        }
        $user = $s['u'];
        $token = $s['t'];
    }
    if (!preg_match('/^[a-z0-9_.-]{1,64}$/i', $user) || !preg_match('/^[A-Za-z0-9]{16,128}$/', $token)) {
        mmi_form($user, 'Enter your cPanel user name and an API token (letters and digits).');
    }
    $cp = new MmiCpanel($user, $token);
    try {
        $cp->uapi('Mysql', 'get_restrictions'); // also checks the token
    } catch (MmiApiError $e) {
        mmi_form($user, $e->getMessage());
    }
    $step = isset($_POST['step']) ? (string) $_POST['step'] : 'check';
    $folder = isset($_POST['folder']) ? trim((string) $_POST['folder'], " /") : null;
    if ($folder === null) {
        $folder = mmi_folder_is_free(__DIR__) ? '' : 'mmcloud';
    }
    if ($folder !== '' && !preg_match('/^[A-Za-z0-9_-]{1,40}$/', $folder)) {
        $folder = 'mmcloud';
    }
    // From the token form (no level yet) automatic updates start ticked; later pages send the checkbox.
    $auto = isset($_POST['level']) ? !empty($_POST['auto_update']) : true;
    $level = isset($_POST['level']) && in_array($_POST['level'], array('patch', 'minor', 'major'), true) ? $_POST['level'] : 'minor';
    $sealed = mmi_seal(array('u' => $user, 't' => $token));
    $keep = $sealed !== null ? array('s' => $sealed) : array('cpuser' => $user, 'token' => $token);
    $panel = 'https://' . mmi_site_host() . ':2083';

    if ($step === 'php') {
        $msg = mmi_switch_php($cp);
        $step = 'check';
    }
    $target = $folder === '' ? __DIR__ : __DIR__ . '/' . $folder;
    if ($step === 'install') {
        $checks = mmi_checks($target);
        if (!mmi_checks_ok($checks)) {
            $step = 'check';
        } elseif ($folder === '' && !mmi_folder_is_free(__DIR__)) {
            $step = 'check';
            $msg = 'This folder has other files; install into a subfolder (or empty the folder first).';
        } else {
            $log = array();
            try {
                $info = mmi_install($cp, array('folder' => $folder, 'auto_update' => $auto, 'level' => $level), $log);
            } catch (Exception $e) {
                $log[] = array(false, $e->getMessage());
                mmi_page('MedManager Cloud: install stopped', mmi_list($log)
                    . '<p>Nothing that was already set up is lost: running the installer again keeps the config and its database.</p>'
                    . '<form method="post" autocomplete="off">' . mmi_hidden($keep + array('step' => 'install', 'folder' => $folder, 'level' => $level, 'auto_update' => $auto ? '1' : ''))
                    . '<button type="submit">Try again</button></form>');
            }
            mmi_done($info, $log, $keep, $folder, $level, $auto);
        }
    }

    // ---- check page
    $checks = mmi_checks($target);
    $b = isset($msg) && $msg !== '' ? '<p class="box">' . h($msg) . '</p>' : '';
    $b .= '<p>cPanel accepted the token (' . h($cp->base) . ').</p><h2>Checks</h2>' . mmi_list($checks);
    if (!$checks['php'][0]) {
        $b .= '<p>This site needs PHP ' . MMI_MIN_PHP . ' or later. The installer can switch it with cPanel\'s MultiPHP Manager:</p>'
            . '<form method="post" autocomplete="off">' . mmi_hidden($keep + array('step' => 'php', 'folder' => $folder))
            . '<button type="submit">Switch this site to the newest PHP</button></form>'
            . '<p><small>On CloudLinux hosts the version is set in <b>cPanel &gt; Software &gt; Select PHP Version</b> instead. '
            . 'Open <a href="' . h($panel) . '" target="_blank" rel="noopener">' . h($panel) . '</a>, change it there, then choose Check again.</small></p>';
    }
    $missing = array();
    foreach ($checks as $k => $c) {
        if (strpos($k, 'ext:') === 0 && $c[0] === false) {
            $missing[] = substr($k, 4);
        }
    }
    if ($missing) {
        $b .= '<div class="box"><p><b>Missing PHP extensions:</b> ' . h(implode(', ', $missing)) . '</p><p>Turn them on in cPanel '
            . '(<a href="' . h($panel) . '" target="_blank" rel="noopener">' . h($panel) . '</a>):</p><ul>'
            . '<li>CloudLinux hosts: <b>Software &gt; Select PHP Version</b>, tab <b>Extensions</b>, tick them.</li>'
            . '<li>EasyApache / MultiPHP hosts: <b>Software &gt; MultiPHP INI Editor</b> can\'t add extensions; ask your host to enable them for your PHP version (in WHM, EasyApache 4).</li>'
            . '</ul><p>Then choose Check again.</p></div>';
    }
    $free = mmi_folder_is_free(__DIR__);
    $b .= '<h2>Where</h2><form method="post" autocomplete="off">' . mmi_hidden($keep);
    if ($free) {
        $b .= '<label><input type="radio" name="folder" value=""' . ($folder === '' ? ' checked' : '') . '> This folder: <code>'
            . h('https://' . mmi_site_host() . rtrim(mmi_url_dir(), '/')) . '</code></label>';
    } else {
        $b .= '<p><small>This folder has other files (a website?), so the server goes into a subfolder. Only that subfolder changes.</small></p>';
    }
    $b .= '<label for="f">' . ($free ? 'or a subfolder' : 'Subfolder') . '</label><input type="text" id="f" name="folder" value="' . h($folder) . '" placeholder="mmcloud">'
        . '<small>The address for MedManager becomes <code>https://' . h(mmi_site_host() . rtrim(mmi_url_dir(), '/')) . '/&lt;subfolder&gt;</code>. Leave it empty for this folder.</small>'
        . '<h2>Updates</h2><label><input type="checkbox" name="auto_update" value="1"' . ($auto ? ' checked' : '') . '> Install updates automatically (signed releases from GitHub, checked every 6 hours)</label>'
        . '<label for="l">Which updates</label><select id="l" name="level">'
        . '<option value="minor"' . ($level !== 'patch' ? ' selected' : '') . '>Every new release (recommended)</option>'
        . '<option value="patch"' . ($level === 'patch' ? ' selected' : '') . '>Only later builds of the installed day\'s release</option></select>'
        . '<small>Releases are numbered by date, like the MedManager app: 2026.1220.2 is the second release made on 20 December 2026.</small>'
        . '<button type="submit" name="step" value="check">Check again</button>'
        . (mmi_checks_ok($checks) ? '<button type="submit" name="step" value="install"><b>Install</b></button>' : '')
        . '</form>';
    mmi_page('MedManager Cloud: install', $b);
}

/** Switches the site's PHP to the newest installed ea-php >= MMI_MIN_PHP. @return string message */
function mmi_switch_php(MmiCpanel $cp)
{
    try {
        $inst = $cp->uapi('LangPHP', 'php_get_installed_versions');
        $best = null;
        foreach ((array) (isset($inst['versions']) ? $inst['versions'] : array()) as $v) {
            if (preg_match('/^(ea|alt)-php(\d)(\d+)$/', $v, $m) && version_compare("$m[2].$m[3]", MMI_MIN_PHP, '>=')
                && ($best === null || version_compare("$m[2].$m[3]", $best[1], '>'))) {
                $best = array($v, "$m[2].$m[3]");
            }
        }
        if ($best === null) {
            return 'cPanel has no PHP ' . MMI_MIN_PHP . ' or later installed. Ask your host for it.';
        }
        $d = $cp->uapi('DomainInfo', 'single_domain_data', array('domain' => mmi_site_host()));
        $vhost = isset($d['servername']) && $d['servername'] !== '' ? $d['servername'] : mmi_site_host();
        $cp->uapi('LangPHP', 'php_set_vhost_versions', array('version' => $best[0], 'vhost' => $vhost));
        return "This site now uses PHP {$best[1]} ($best[0]). If the checks below still show the old version, wait a minute and choose Check again.";
    } catch (Exception $e) {
        return 'Could not switch PHP: ' . $e->getMessage() . ' Change it in cPanel > Software > MultiPHP Manager (or Select PHP Version on CloudLinux).';
    }
}

function mmi_done(array $info, array $log, array $keep, $folder, $level, $auto)
{
    $b = mmi_list($log);
    if ($info['smoke'] !== null) {
        $b .= '<div class="box"><p>The server did not answer yet. Common causes: the site has no HTTPS certificate yet (AutoSSL can take a while), '
            . 'or the host puts a "verify you are human" page in front of the site (ask them to exempt this address).</p>'
            . '<form method="post" autocomplete="off">' . mmi_hidden($keep + array('step' => 'install', 'folder' => $folder, 'level' => $level, 'auto_update' => $auto ? '1' : ''))
            . '<button type="submit">Check again</button></form></div>';
    }
    if ($info['server_key'] !== null) {
        $b .= '<div class="box"><p><b>Keep a copy of this server key now</b> (in a password manager). It is shown only this once. '
            . 'Without it, recovery backups stored on this server can\'t be opened, e.g. after restoring the site from a backup that lost the config file.</p>'
            . '<p class="key">' . h($info['server_key']) . '</p><p><small>It is also in ' . h(mmi_config_path()) . '.</small></p></div>';
    }
    $b .= '<h2>Address for MedManager</h2><p>In MedManager, open <b>Cloud Connect</b> and enter this server address:</p>'
        . '<p class="addr">' . h($info['public_url']) . '</p>';
    if ($info['smoke'] === null) {
        mmi_unseal_end();
        $deleted = @unlink(__FILE__);
        $b .= $deleted ? '<p>The installer has deleted itself.</p>'
            : '<p class="box">Delete this installer file now (' . h(__FILE__) . '): it could not delete itself.</p>';
        $b .= '<p><small>You can revoke the API token now (cPanel &gt; Security &gt; Manage API Tokens).</small></p>';
    }
    mmi_page($info['smoke'] === null ? 'MedManager Cloud is installed' : 'MedManager Cloud: almost done', $b);
}

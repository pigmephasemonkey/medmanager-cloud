<?php
// Tests for signed releases and the cron updater (src/Release.php, bin/update.php), end to end on this machine:
// a fake GitHub release folder served by PHP's built-in server, a release install in a temporary home folder, and
// the site itself (docroot shim) on a second built-in server in front of the mmcc_test database.
//   php tests/release/run.php        (env MMCC_TEST_DSN / USER / PASS as tests/run.php)
// Releases here are signed with a throwaway test key; the last checks confirm the real updater refuses them.
declare(strict_types=1);

$root = dirname(__DIR__, 2);
require "$root/src/Release.php";
require __DIR__ . '/build.php';

use MmCloud\Release;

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

$tmp = sys_get_temp_dir() . '/mmcc-release-' . bin2hex(random_bytes(4));
mkdir($tmp);
$gh = "$tmp/gh";
$home = "$tmp/home/medmanager-cloud";
$site = "$tmp/site";
mkdir($gh);
mkdir($home, 0755, true);
mkdir($site);
$priv = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($priv, $privPem);
$pubPem = openssl_pkey_get_details($priv)['key'];

$ghPort = 8091;
$sitePort = 8092;
$base = "http://127.0.0.1:$ghPort";
$publicUrl = "http://127.0.0.1:$sitePort";
$dsn = getenv('MMCC_TEST_DSN') ?: 'mysql:host=localhost;dbname=mmcc_test;charset=utf8mb4';
$config = ['dsn' => $dsn, 'user' => getenv('MMCC_TEST_USER') ?: 'mmcc', 'pass' => getenv('MMCC_TEST_PASS') ?: 'testpw',
    'server_key' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='), 'cron_key' => 'cronsecret',
    'public_url' => $publicUrl, 'update_url' => $base];
file_put_contents("$tmp/config.php", '<?php return ' . var_export($config, true) . ";\n");

$procs = [];
$serve = function (string $cmd) use (&$procs, $tmp): void {
    $procs[] = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['file', "$tmp/server.log", 'a'], 2 => ['file', "$tmp/server.log", 'a']], $p);
};
$serve(sprintf('exec php -S 127.0.0.1:%d -t %s', $ghPort, escapeshellarg($gh)));
$serve(sprintf('MMCC_CONFIG=%s exec php -S 127.0.0.1:%d %s', escapeshellarg("$tmp/config.php"), $sitePort, escapeshellarg("$site/index.php")));
register_shutdown_function(function () use (&$procs, $tmp) {
    foreach ($procs as $p) {
        proc_terminate($p);
    }
    Release::removeTree($tmp);
});
for ($i = 0; $i < 50 && @fsockopen('127.0.0.1', $ghPort) === false; $i++) {
    usleep(100000);
}
usleep(300000);

// ---- versions
check(Release::allowed('1.2.3', '1.2.4', 'patch') && !Release::allowed('1.2.3', '1.3.0', 'patch'), 'patch level');
check(Release::allowed('1.2.3', '1.3.0', 'minor') && !Release::allowed('1.2.3', '2.0.0', 'minor'), 'minor level');
check(Release::allowed('1.2.3', '2.0.0', 'major') && !Release::allowed('1.2.3', '1.2.3', 'major'), 'major level, same version');
check(!Release::allowed('1.10.0', '1.9.9', 'major') && Release::allowed('1.9.9', '1.10.0', 'minor'), 'numeric compare, no downgrade');
check(!Release::isVersion('1.2') && !Release::isVersion('01.2.3') && !Release::isVersion('1.2.3-beta') && Release::isVersion('10.0.1'), 'version format');
// date releases (yyyy.Mdd.N, since 2026.1220.1)
check(Release::isDateVersion('2026.1220.1') && Release::isDateVersion('2027.105.2') && Release::isDateVersion('2028.229.1')
    && Release::isVersion('2026.1220.1'), 'date release format');
check(!Release::isDateVersion('1.0.0') && !Release::isDateVersion('2026.1220.0') && !Release::isDateVersion('2026.1220.01')
    && !Release::isDateVersion('2026.0105.1') && !Release::isDateVersion('2026.1232.1') && !Release::isDateVersion('2027.229.1')
    && !Release::isDateVersion('2026.1301.1') && !Release::isDateVersion('2026.1220'), 'not date releases');
check(Release::compare('2026.1220.1', '1.0.0') > 0 && Release::compare('2026.1220.2', '2026.1220.1') > 0
    && Release::compare('2026.1221.1', '2026.1220.9') > 0 && Release::compare('2027.105.1', '2026.1231.3') > 0
    && Release::compare('2026.1220.10', '2026.1220.9') > 0, 'date releases sort by day, then build');
check(Release::allowed('1.0.0', '2026.1220.1', 'minor') && Release::allowed('1.0.0', '2026.1220.1', 'major')
    && !Release::allowed('1.0.0', '2026.1220.1', 'patch'), '1.0.0 moves to date numbering at minor and major, not patch');
check(Release::allowed('2026.1220.1', '2026.1220.2', 'patch') && !Release::allowed('2026.1220.2', '2026.1221.1', 'patch')
    && !Release::allowed('2026.1231.1', '2027.101.1', 'patch'), 'patch: later builds of the same day only');
check(Release::allowed('2026.1220.2', '2027.105.1', 'minor') && Release::allowed('2026.1220.2', '2027.105.1', 'major')
    && !Release::allowed('2026.1220.2', '2026.1220.1', 'major') && !Release::allowed('2026.1220.1', '2026.1220.1', 'minor')
    && !Release::allowed('2026.1220.1', '1.9.0', 'major') && !Release::allowed('2026.1220.1', '2026.1221.1', 'bogus'),
    'minor and major: any newer date release, never older');

// ---- signature
$data = '{"version":"1.0.0"}';
openssl_sign($data, $s, $privPem, OPENSSL_ALGO_SHA256);
check(Release::verify($data, base64_encode($s), $pubPem), 'good signature verifies');
check(!Release::verify($data . ' ', base64_encode($s), $pubPem), 'changed data fails');
check(!Release::verify($data, base64_encode($s)), 'test signature fails against the embedded release key');
check(!Release::verify($data, 'not base64!', $pubPem) && !Release::verify($data, '', $pubPem), 'bad signature text fails');
check(openssl_pkey_get_public(Release::PUBLIC_KEY) !== false && openssl_pkey_get_details(openssl_pkey_get_public(Release::PUBLIC_KEY))['bits'] === 4096,
    'embedded key is RSA 4096');

// ---- first install (what mminstall.cpanel.php does)
$l100 = build_release($root, $gh, '1.0.0', $privPem);
publish_latest($gh, '1.0.0');
$latest = Release::fetchLatest($base, $pubPem);
check($latest['version'] === '1.0.0' && count($latest['assets']) === 3, 'fetchLatest');
Release::install($home, $latest, $base);
check(Release::activate($home, '1.0.0', fn($v) => null) === null && Release::current($home) === '1.0.0', 'first install');
Release::writeEntryShims($home);
file_put_contents("$site/index.php", Release::docrootIndex($home));
check(is_file("$home/releases/1.0.0/public/index.php") && !is_dir("$home/releases/1.0.0/medmanager-cloud-1.0.0"), 'unpacked without the top folder');
check(Release::smoke($publicUrl, '1.0.0', 1) === null, 'site answers through the docroot shim');
$info = json_decode((string) @file_get_contents("$publicUrl/v1/server"), true);
check(($info['release'] ?? null) === '1.0.0', 'GET /v1/server reports release 1.0.0 ' . json_encode($info));

$run = function (array $extra = [], ?int $now = null) use ($home, $config, $base, $pubPem): array {
    return Release::runUpdate($home, $extra + $config, $base, $pubPem, $now);
};

// ---- nothing to do: quiet
[$code, $out] = $run();
check($code === 0 && $out === '', 'no update: no output ' . $out);

// ---- patch update
build_release($root, $gh, '1.0.1', $privPem);
publish_latest($gh, '1.0.1');
[$code, $out] = $run();
check($code === 0 && $out === "MedManager Cloud updated from 1.0.0 to 1.0.1.\n", 'patch update: ' . $out);
check(Release::current($home) === '1.0.1' && trim(file_get_contents("$home/current")) === '1.0.1', 'pointer on 1.0.1');
check(Release::smoke($publicUrl, '1.0.1', 1) === null, 'site runs 1.0.1');
[$code, $out] = $run();
check($code === 0 && $out === '', 'second run quiet');

// ---- level: a minor release with auto_update_level patch is announced once
build_release($root, $gh, '1.1.0', $privPem);
publish_latest($gh, '1.1.0');
[$code, $out] = $run(['auto_update_level' => 'patch']);
check($code === 0 && str_contains($out, '1.1.0 is available') && Release::current($home) === '1.0.1', 'patch level holds back 1.1.0: ' . $out);
[$code, $out] = $run(['auto_update_level' => 'patch']);
check($out === '', 'notice only once');
[$code, $out] = $run(['auto_update' => false]);
check($out === '' && Release::current($home) === '1.0.1', 'auto_update off: no install');
[$code, $out] = $run(['auto_update_level' => 'patch', '__force' => true]);
check($code === 0 && str_contains($out, 'updated from 1.0.1 to 1.1.0'), '--force installs: ' . $out);

// ---- bad signature: refused, nothing changes
build_release($root, $gh, '1.1.1', $privPem);
publish_latest($gh, '1.1.1');
file_put_contents("$gh/latest/download/latest.json", str_replace('"1.1.1"', '"1.1.2"', file_get_contents("$gh/latest/download/latest.json")));
[$code, $out] = $run();
check($code === 1 && str_contains($out, 'signature check failed') && Release::current($home) === '1.1.0', 'tampered latest.json refused: ' . $out);
[$code, $out] = $run();
check($out === '', 'same error not repeated within a day');
[$code, $out] = $run([], time() + 86400 + 60);
check(str_contains($out, 'signature check failed'), 'same error repeated after a day');

// ---- zip that doesn't match its SHA-256
publish_latest($gh, '1.1.1');
$zip = "$gh/download/v1.1.1/medmanager-cloud-php-1.1.1.zip";
$good = file_get_contents($zip);
file_put_contents($zip, substr($good, 0, -1) . chr(ord(substr($good, -1)) ^ 1));
[$code, $out] = $run();
check($code === 1 && str_contains($out, 'SHA-256') && Release::current($home) === '1.1.0', 'changed zip refused: ' . $out);
file_put_contents($zip, $good);
[$code, $out] = $run();
check(str_contains($out, 'updated from 1.1.0 to 1.1.1'), 'fixed zip installs: ' . $out);

// ---- syntax error in the new release: refused before the switch
build_release($root, $gh, '1.1.2', $privPem, function (string $kind, array $f) {
    if ($kind === 'php') {
        $f['src/App.php'] .= "\nfunction ( {\n";
    }
    return $f;
});
publish_latest($gh, '1.1.2');
[$code, $out] = $run();
check($code === 1 && str_contains($out, 'syntax error in src/App.php') && Release::current($home) === '1.1.1', 'syntax error refused: ' . $out);

// ---- release that loads but doesn't answer: switched back
build_release($root, $gh, '1.1.3', $privPem, function (string $kind, array $f) {
    if ($kind === 'php') {
        $f['public/index.php'] = "<?php\nhttp_response_code(500);\necho 'broken';\n";
    }
    return $f;
});
publish_latest($gh, '1.1.3');
[$code, $out] = $run();
check($code === 1 && str_contains($out, 'update to 1.1.3 failed') && str_contains($out, 'Switched back to 1.1.1'), 'broken release rolled back: ' . $out);
check(Release::current($home) === '1.1.1' && Release::smoke($publicUrl, '1.1.1', 1) === null, 'site back on 1.1.1');
[$code, $out] = $run();
check($out === '' && Release::current($home) === '1.1.1', 'failed version not retried within a day');

// ---- min_php
build_release($root, $gh, '1.1.4', $privPem, null, '99.0');
publish_latest($gh, '1.1.4');
[$code, $out] = $run();
check(str_contains($out, 'needs PHP 99.0') && Release::current($home) === '1.1.1', 'min_php respected: ' . $out);

// ---- lock: a second run while one is busy does nothing
build_release($root, $gh, '1.1.5', $privPem);
publish_latest($gh, '1.1.5');
$lock = fopen("$home/update.lock", 'c');
flock($lock, LOCK_EX);
[$code, $out] = $run();
check($code === 0 && $out === '' && Release::current($home) === '1.1.1', 'locked: quiet, no change');
flock($lock, LOCK_UN);
fclose($lock);
[$code, $out] = $run();
check(str_contains($out, 'updated from 1.1.1 to 1.1.5'), 'after the lock: update ' . $out);

// ---- prune: current + 2 previous
$left = array_map('basename', glob("$home/releases/*", GLOB_ONLYDIR));
sort($left);
check($left === ['1.1.0', '1.1.1', '1.1.5'], 'keeps current and two previous, not failed ones: ' . implode(',', $left));
check(glob("$home/releases/.*-*") === [] && glob("$home/current.tmp-*") === [], 'no temp files left');

// ---- zip with an entry outside its folder
$evil = "$tmp/evil.zip";
$z = new ZipArchive();
$z->open($evil, ZipArchive::CREATE);
$z->addFromString('medmanager-cloud-9.9.9/VERSION', "9.9.9\n");
$z->addFromString('medmanager-cloud-9.9.9/../../escape.php', '<?php');
$z->close();
try {
    Release::unpack($evil, "$tmp/evil-out", 'medmanager-cloud-9.9.9');
    check(false, 'zip slip refused');
} catch (RuntimeException $e) {
    check(str_contains($e->getMessage(), 'outside') && !file_exists("$tmp/escape.php") && !file_exists("$tmp/evil-out"), 'zip slip refused');
}

// ---- the real updater (bin/update.php through the entry shim) refuses test-signed releases
build_release($root, $gh, '1.2.0', $privPem);
publish_latest($gh, '1.2.0');
$cmd = sprintf('MMCC_CONFIG=%s php %s 2>&1', escapeshellarg("$tmp/config.php"), escapeshellarg("$home/update.php"));
exec($cmd, $lines, $rc);
check($rc === 1 && str_contains(implode("\n", $lines), 'signature check failed') && Release::current($home) === '1.1.5',
    'bin/update.php with the embedded key refuses a test-signed release: ' . implode(' ', $lines));
exec(sprintf('php %s 2>&1', escapeshellarg("$root/bin/update.php")), $lines2, $rc2);
check($rc2 === 1 && str_contains(implode("\n", $lines2), 'works only in a release install'), 'bin/update.php in a git checkout refuses');
exec(sprintf('MMCC_CONFIG=%s php %s 2>&1', escapeshellarg("$tmp/config.php"), escapeshellarg("$home/cron.php")), $lines3, $rc3);
check($rc3 === 0 && str_contains(implode("\n", $lines3), '"challenges"'), 'cron entry shim runs bin/cron.php: ' . implode(' ', $lines3));

// ---- move to date numbering: 1.1.5 -> 2026.1220.1 at the default level, then a same-day build at 'patch'
build_release($root, $gh, '2026.1220.1', $privPem);
publish_latest($gh, '2026.1220.1');
[$code, $out] = $run(['auto_update_level' => 'patch']);
check($code === 0 && str_contains($out, '2026.1220.1 is available') && Release::current($home) === '1.1.5', 'patch level holds back the first date release: ' . $out);
[$code, $out] = $run(['auto_update_level' => 'minor']);
check($code === 0 && $out === "MedManager Cloud updated from 1.1.5 to 2026.1220.1.\n" && Release::current($home) === '2026.1220.1', 'minor level moves to 2026.1220.1: ' . $out);
check(Release::smoke($publicUrl, '2026.1220.1', 1) === null, 'site reports release 2026.1220.1');
build_release($root, $gh, '2026.1220.2', $privPem);
publish_latest($gh, '2026.1220.2');
[$code, $out] = $run(['auto_update_level' => 'patch']);
check($code === 0 && str_contains($out, 'updated from 2026.1220.1 to 2026.1220.2'), 'patch level installs a same-day build: ' . $out);
build_release($root, $gh, '2026.1221.1', $privPem);
publish_latest($gh, '2026.1221.1');
[$code, $out] = $run(['auto_update_level' => 'patch']);
check(str_contains($out, '2026.1221.1 is available') && Release::current($home) === '2026.1220.2', 'patch level holds back the next day: ' . $out);
[$code, $out] = $run(['auto_update_level' => 'major']);
check($code === 0 && str_contains($out, 'updated from 2026.1220.2 to 2026.1221.1'), 'major level installs the next day: ' . $out);
$kept = array_map('basename', glob("$home/releases/*", GLOB_ONLYDIR) ?: []);
sort($kept);
check($kept === ['2026.1220.1', '2026.1220.2', '2026.1221.1'], 'pruning keeps the current and two older date releases, removes 1.1.5: ' . implode(' ', $kept));

// ---- PHP-6: the release is picked by version from releases.atom, not by GitHub's "Latest" mark
$atom = function (array $tags) use ($gh): void {
    $e = '';
    foreach ($tags as $t) {
        $e .= "<entry><id>tag:github.com,2008:Repository/1/$t</id><link rel=\"alternate\" type=\"text/html\" href=\"https://github.com/o/r/releases/tag/$t\"/><title>$t</title></entry>\n";
    }
    file_put_contents("$gh/releases.atom", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<feed xmlns=\"http://www.w3.org/2005/Atom\">\n$e</feed>\n");
};
check(Release::feedUrl('https://github.com/o/r/releases') === 'https://github.com/o/r/releases.atom', 'feed address next to the releases');
build_release($root, $gh, '2026.1222.1', $privPem);
Release::removeTree("$gh/latest"); // the server-list release took the "Latest" mark: latest/download/ has no latest.json
$atom(['server-list', 'v2026.1221.1', 'v2026.1222.1', 'v1.1.5', 'v1.0.0']);
check(Release::feedVersions($base) === ['2026.1222.1', '2026.1221.1', '1.1.5', '1.0.0'], 'feed versions, newest first, server-list ignored: ' . json_encode(Release::feedVersions($base)));
[$code, $out] = $run(['auto_update_level' => 'major']);
check($code === 0 && str_contains($out, 'updated from 2026.1221.1 to 2026.1222.1'), 'update found through the feed without a "Latest" release: ' . $out);
$atom(['v2026.1223.1', 'server-list', 'v2026.1222.1']); // listed, but its assets aren't there (yet)
check(Release::fetchLatest($base, $pubPem)['version'] === '2026.1222.1', 'a listed release without latest.json: the next one');
unlink("$gh/releases.atom");
mkdir("$gh/latest/download", 0755, true);
publish_latest($gh, '2026.1221.1');
check(Release::fetchLatest($base, $pubPem)['version'] === '2026.1221.1', 'no feed: latest/download/ as before');
[$code, $out] = $run(['auto_update_level' => 'major']);
check($code === 0 && $out === '' && Release::current($home) === '2026.1222.1', 'an older "Latest" release is no downgrade');

// ---- docroot files
$ht = Release::docrootHtaccess('/mmcloud', true);
check(str_contains($ht, 'RewriteBase /mmcloud/') && !str_contains($ht, 'stealthit') && str_contains($ht, 'HTTP_AUTHORIZATION'), 'docroot .htaccess');
check(str_contains(Release::docrootHtaccess('/', false), "RewriteBase /\n") && !str_contains(Release::docrootHtaccess('', false), 'HTTPS'), 'docroot .htaccess at the site root');

echo $fails === 0 ? "OK: $checks checks, 0 failed\n" : "FAILED: $fails of $checks checks\n";
exit($fails === 0 ? 0 : 1);

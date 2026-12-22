<?php
declare(strict_types=1);

namespace MmCloud;

/**
 * Signed releases: download, check and switch. Used by bin/update.php (cron) and the WordPress plugin's updater;
 * mminstall.cpanel.php carries its own copy of the download and signature check (it runs before any release is on
 * the server) and then calls activate() and writeEntryShims() from the release it installed.
 *
 * Release assets (tools/Publish-CloudRelease.ps1 makes them on the build PC):
 *   latest.json       {"version","published","min_php","assets":[{"kind","name","size","sha256"}]}
 *   latest.json.sig   base64 RSA-SHA256 (PKCS#1 v1.5) over the exact bytes of latest.json
 *   medmanager-cloud-php-<v>.zip, medmanager-cloud-wordpress-<v>.zip
 * Only latest.json is signed; it carries every zip's SHA-256.
 *
 * Layout of a release install (cPanel installer):
 *   ~/medmanager-cloud/releases/<version>/   one unpacked PHP zip per version (current + 2 previous are kept)
 *   ~/medmanager-cloud/current               the running version, one line ("2026.1220.1"), switched by rename()
 *   ~/medmanager-cloud/cron.php, update.php  entry shims for cron: run bin/cron.php / bin/update.php of current
 *   <docroot>/index.php + .htaccess          shim that requires releases/<current>/public/index.php
 *   ~/medmanager-cloud-config.php            the config bootstrap.php reads (mode 0600)
 */
final class Release
{
    public const REPO = 'pigmephasemonkey/medmanager-cloud';
    /** Release download URLs, not the GitHub API: shared hosts share IPs, and the unauthenticated API allows 60 calls an hour per IP. */
    public const BASE_URL = 'https://github.com/pigmephasemonkey/medmanager-cloud/releases';
    /** MedManager's release key (RSA 4096, alias "medmanager"; certificate SHA-256 C30D1CFD...4FADD939). */
    public const PUBLIC_KEY = <<<'PEM'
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
PEM;
    public const VERSION_RE = '/^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/D';
    private const MAX_JSON = 65536;
    private const MAX_ZIP = 32 * 1024 * 1024;
    /** Files a PHP release must have; check() refuses a folder without them. */
    private const REQUIRED = ['VERSION', 'public/index.php', 'src/bootstrap.php', 'src/App.php', 'src/Move.php', 'src/Db.php',
        'src/Release.php', 'bin/cron.php', 'bin/update.php', 'migrations/001_init.sql'];

    // ------------------------------------------------------------------ versions

    public static function isVersion(string $v): bool
    {
        return preg_match(self::VERSION_RE, $v) === 1;
    }

    /** < 0, 0, > 0 like strcmp, for X.Y.Z versions (date releases yyyy.Mdd.N included). */
    public static function compare(string $a, string $b): int
    {
        return version_compare($a, $b);
    }

    /**
     * A date release number like the MedManager app's: yyyy.Mdd.N (2026.1220.1 = the first release on 20 December
     * 2026, 2027.105.2 = the second on 5 January 2027). No leading zeros, so it is also a valid X.Y.Z for
     * isVersion() and version_compare() puts it above every 1.x release and orders it by date, then N.
     */
    public static function isDateVersion(string $v): bool
    {
        if (preg_match('/^(20\d\d)\.([1-9]|1[0-2])(\d\d)\.([1-9]\d{0,3})$/D', $v, $m) !== 1) {
            return false;
        }
        return checkdate((int) $m[2], (int) $m[3], (int) $m[1]);
    }

    /**
     * Whether an update from $installed to $latest is allowed at $level.
     *
     * Date releases (yyyy.Mdd.N, the numbering since 2026.1220.1) say when a release was made, not how big it is, so
     * for them 'patch' means "later builds of the release this server runs" (same yyyy.Mdd, e.g. 2026.1220.1 ->
     * 2026.1220.2) and 'minor' and 'major' both mean "any newer release". The move from the old 1.x numbering to a
     * date release counts as newer for 'minor' and 'major' (so default installs move on by themselves), not for
     * 'patch'. Between two old X.Y.Z releases the levels keep their meaning: 'patch' (same X.Y), 'minor' (same X),
     * 'major' (any newer version).
     */
    public static function allowed(string $installed, string $latest, string $level): bool
    {
        if (!self::isVersion($installed) || !self::isVersion($latest) || self::compare($latest, $installed) <= 0) {
            return false;
        }
        [$a1, $b1] = explode('.', $installed);
        [$a2, $b2] = explode('.', $latest);
        if (self::isDateVersion($latest)) {
            return match ($level) {
                'patch' => self::isDateVersion($installed) && $a1 === $a2 && $b1 === $b2,
                'minor', 'major' => true,
                default => false,
            };
        }
        return match ($level) {
            'patch' => $a1 === $a2 && $b1 === $b2,
            'minor' => $a1 === $a2,
            'major' => true,
            default => false,
        };
    }

    // ------------------------------------------------------------------ download and signature

    /** GET over HTTPS (plain http only to 127.0.0.1/localhost, for the tests), following redirects. Throws on failure. */
    public static function http(string $url, int $maxBytes, int $timeout = 60): string
    {
        self::checkUrl($url);
        $ua = 'MedManager-Cloud-Updater/' . self::installedVersionHint();
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            $buf = '';
            $tooBig = false;
            curl_setopt_array($ch, [
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_MAXREDIRS => 5,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | (self::isLoopback($url) ? CURLPROTO_HTTP : 0),
                CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS | (self::isLoopback($url) ? CURLPROTO_HTTP : 0),
                CURLOPT_CONNECTTIMEOUT => 20,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_USERAGENT => $ua,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$buf, &$tooBig, $maxBytes): int {
                    if (strlen($buf) + strlen($chunk) > $maxBytes) {
                        $tooBig = true;
                        return 0;
                    }
                    $buf .= $chunk;
                    return strlen($chunk);
                },
            ]);
            $ok = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
            unset($ch); // curl_close() is a no-op since PHP 8.0 and deprecated in 8.5
            if ($tooBig) {
                throw new \RuntimeException("download too large: $url");
            }
            if ($ok === false) {
                throw new \RuntimeException("download failed: $url ($err)");
            }
            if ($status !== 200) {
                throw new \RuntimeException("download failed: $url (HTTP $status)");
            }
            return $buf;
        }
        if (!filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN)) {
            throw new \RuntimeException('cannot download: PHP has neither the curl extension nor allow_url_fopen');
        }
        $ctx = stream_context_create([
            'http' => ['method' => 'GET', 'follow_location' => 1, 'max_redirects' => 5, 'timeout' => $timeout,
                'user_agent' => $ua, 'ignore_errors' => true],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $fh = @fopen($url, 'rb', false, $ctx);
        if ($fh === false) {
            throw new \RuntimeException("download failed: $url");
        }
        $buf = (string) stream_get_contents($fh, $maxBytes + 1);
        $meta = stream_get_meta_data($fh);
        fclose($fh);
        $status = 0;
        foreach ((array) ($meta['wrapper_data'] ?? []) as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $h, $m)) {
                $status = (int) $m[1]; // the last status line is the final answer after redirects
            } elseif (preg_match('#^Location:\s*(\S+)#i', (string) $h, $m) && !str_starts_with($m[1], 'https://') && !self::isLoopback($url)) {
                throw new \RuntimeException("download refused: redirect away from HTTPS ($url)");
            }
        }
        if ($status !== 200) {
            throw new \RuntimeException("download failed: $url (HTTP $status)");
        }
        if (strlen($buf) > $maxBytes) {
            throw new \RuntimeException("download too large: $url");
        }
        return $buf;
    }

    private static function isLoopback(string $url): bool
    {
        return preg_match('#^http://(127\.0\.0\.1|localhost)(:\d+)?/#', $url) === 1;
    }

    private static function checkUrl(string $url): void
    {
        if (!str_starts_with($url, 'https://') && !self::isLoopback($url)) {
            throw new \RuntimeException("refusing a non-HTTPS address: $url");
        }
    }

    private static function installedVersionHint(): string
    {
        $v = trim((string) @file_get_contents(dirname(__DIR__) . '/VERSION'));
        return self::isVersion($v) ? $v : '0';
    }

    /** RSA-SHA256 (PKCS#1 v1.5) signature check; $sigB64 is the base64 text of latest.json.sig. */
    public static function verify(string $data, string $sigB64, string $publicPem = self::PUBLIC_KEY): bool
    {
        $sig = base64_decode(trim($sigB64), true);
        if ($sig === false || $sig === '') {
            return false;
        }
        $key = openssl_pkey_get_public($publicPem);
        if ($key === false) {
            return false;
        }
        return openssl_verify($data, $sig, $key, OPENSSL_ALGO_SHA256) === 1;
    }

    /** Checks latest.json's fields. @return array the parsed file */
    public static function parseLatest(string $raw): array
    {
        $j = json_decode($raw, true);
        if (!is_array($j) || !is_string($j['version'] ?? null) || !self::isVersion($j['version'])
            || !is_array($j['assets'] ?? null) || $j['assets'] === []) {
            throw new \RuntimeException('latest.json: bad format');
        }
        if (isset($j['min_php']) && (!is_string($j['min_php']) || preg_match('/^\d+\.\d+(\.\d+)?$/D', $j['min_php']) !== 1)) {
            throw new \RuntimeException('latest.json: bad min_php');
        }
        foreach ($j['assets'] as $a) {
            if (!is_array($a) || !is_string($a['kind'] ?? null) || !is_string($a['name'] ?? null)
                || preg_match('/^[A-Za-z0-9._-]{1,200}$/D', $a['name']) !== 1
                || !is_int($a['size'] ?? null) || $a['size'] <= 0 || $a['size'] > self::MAX_ZIP
                || !is_string($a['sha256'] ?? null) || preg_match('/^[0-9a-f]{64}$/D', $a['sha256']) !== 1) {
                throw new \RuntimeException('latest.json: bad asset entry');
            }
        }
        return $j;
    }

    /**
     * The newest signed server release: latest.json and latest.json.sig, signature checked. Refuses on any failure.
     *
     * The release is picked by version from the repository's release feed (releases.atom: the newest releases, no
     * API call, so no 60-an-hour limit shared by every account on a host), among tags v<version> only: other releases
     * (server-list) are ignored, and GitHub's "Latest" mark doesn't matter. When the feed can't be read or names no
     * usable release, GitHub's latest/download/ address is used, as before.
     * @return array parsed latest.json
     */
    public static function fetchLatest(string $base = self::BASE_URL, string $publicPem = self::PUBLIC_KEY): array
    {
        $base = rtrim($base, '/');
        foreach (array_slice(self::feedVersions($base), 0, 3) as $v) {
            try {
                $j = self::fetchSigned("$base/download/v$v", $publicPem);
                if ($j['version'] === $v) {
                    return $j;
                }
            } catch (\Throwable $e) {
                // try the next one, then latest/download/
            }
        }
        return self::fetchSigned("$base/latest/download", $publicPem);
    }

    /** latest.json and its signature from one folder of release assets. */
    private static function fetchSigned(string $dir, string $publicPem): array
    {
        $raw = self::http("$dir/latest.json", self::MAX_JSON, 30);
        $sig = self::http("$dir/latest.json.sig", 4096, 30);
        if (!self::verify($raw, $sig, $publicPem)) {
            throw new \RuntimeException('latest.json: signature check failed');
        }
        return self::parseLatest($raw);
    }

    /** The feed's URL: <base>.atom for GitHub's .../releases, else <base>/releases.atom (the tests' local folder). */
    public static function feedUrl(string $base): string
    {
        $base = rtrim($base, '/');
        return str_ends_with($base, '/releases') ? "$base.atom" : "$base/releases.atom";
    }

    /** Server release versions named in the release feed, newest first; [] when it can't be read. @return string[] */
    public static function feedVersions(string $base): array
    {
        try {
            $atom = self::http(self::feedUrl($base), 1024 * 1024, 30);
        } catch (\Throwable $e) {
            return [];
        }
        preg_match_all('#/releases/tag/v([0-9.]{5,20})["<?\#]#', $atom, $m);
        $vs = array_values(array_unique(array_filter($m[1], [self::class, 'isVersion'])));
        usort($vs, fn(string $a, string $b): int => self::compare($b, $a));
        return $vs;
    }

    /** @return array the asset entry of one kind ("php" or "wordpress") */
    public static function asset(array $latest, string $kind): array
    {
        foreach ($latest['assets'] as $a) {
            if ($a['kind'] === $kind) {
                return $a;
            }
        }
        throw new \RuntimeException("latest.json: no $kind asset");
    }

    /** Download URL of an asset: the tagged release, so a newer release published meanwhile can't swap the file. */
    public static function assetUrl(string $base, array $latest, array $asset): string
    {
        return rtrim($base, '/') . '/download/v' . $latest['version'] . '/' . $asset['name'];
    }

    /** Downloads an asset to $dest and checks size and SHA-256 against the signed latest.json. */
    public static function download(string $base, array $latest, array $asset, string $dest): void
    {
        $data = self::http(self::assetUrl($base, $latest, $asset), self::MAX_ZIP, 300);
        if (strlen($data) !== $asset['size'] || !hash_equals($asset['sha256'], hash('sha256', $data))) {
            throw new \RuntimeException($asset['name'] . ': size or SHA-256 does not match latest.json');
        }
        if (@file_put_contents($dest, $data) !== strlen($data)) {
            throw new \RuntimeException("cannot write $dest");
        }
    }

    // ------------------------------------------------------------------ unpack and check

    /**
     * Unpacks a release zip into $dest (which must not exist), dropping the zip's top folder "<prefix>/". Entries
     * outside that folder, absolute paths and ".." are refused. Uses ZipArchive, else PharData.
     */
    public static function unpack(string $zip, string $dest, string $prefix): void
    {
        if (file_exists($dest)) {
            throw new \RuntimeException("$dest exists already");
        }
        $tmp = $dest . '.unpack-' . bin2hex(random_bytes(4));
        if (!@mkdir($tmp, 0755, true)) {
            throw new \RuntimeException("cannot create $tmp");
        }
        try {
            $names = [];
            if (class_exists(\ZipArchive::class)) {
                $z = new \ZipArchive();
                if ($z->open($zip) !== true) {
                    throw new \RuntimeException('cannot open the zip');
                }
                for ($i = 0; $i < $z->numFiles; $i++) {
                    $names[] = (string) $z->getNameIndex($i);
                }
                self::checkNames($names, $prefix);
                if (!$z->extractTo($tmp)) {
                    throw new \RuntimeException('cannot unpack the zip');
                }
                $z->close();
            } elseif (class_exists(\PharData::class)) {
                $zip = realpath($zip) ?: $zip;
                $p = new \PharData($zip);
                foreach (new \RecursiveIteratorIterator($p, \RecursiveIteratorIterator::SELF_FIRST) as $f) {
                    $names[] = substr($f->getPathname(), strlen('phar://' . $zip . '/')) . ($f->isDir() ? '/' : '');
                }
                self::checkNames($names, $prefix);
                $p->extractTo($tmp);
            } else {
                throw new \RuntimeException('PHP has neither the zip nor the phar extension');
            }
            if (!is_dir("$tmp/$prefix")) {
                throw new \RuntimeException("the zip has no $prefix/ folder");
            }
            if (!@rename("$tmp/$prefix", $dest)) {
                throw new \RuntimeException("cannot move the release to $dest");
            }
        } finally {
            self::removeTree($tmp);
        }
    }

    /** @param string[] $names */
    private static function checkNames(array $names, string $prefix): void
    {
        if ($names === []) {
            throw new \RuntimeException('the zip is empty');
        }
        foreach ($names as $n) {
            $n = str_replace('\\', '/', $n);
            if (!str_starts_with($n, $prefix . '/') || str_contains($n, '/../') || str_ends_with($n, '/..')
                || str_contains($n, "\0") || preg_match('#(^|/)\.\.?(/|$)#', substr($n, strlen($prefix) + 1)) === 1) {
                throw new \RuntimeException('the zip has an entry outside its folder: ' . substr($n, 0, 100));
            }
        }
    }

    /**
     * Load check of an unpacked release: the required files are there, VERSION says $version, and every .php file
     * parses (token_get_all with TOKEN_PARSE: the same syntax check as php -l, without running a shell).
     */
    public static function check(string $dir, string $version): void
    {
        foreach (self::REQUIRED as $f) {
            if (!is_file("$dir/$f")) {
                throw new \RuntimeException("release check: $f is missing");
            }
        }
        $v = trim((string) file_get_contents("$dir/VERSION"));
        if ($v !== $version) {
            throw new \RuntimeException("release check: VERSION says $v, expected $version");
        }
        if (!function_exists('token_get_all')) {
            return; // no tokenizer extension: the smoke check after the switch still catches a broken release
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if ($f->isFile() && str_ends_with($f->getFilename(), '.php')) {
                try {
                    token_get_all((string) file_get_contents($f->getPathname()), TOKEN_PARSE);
                } catch (\ParseError $e) {
                    throw new \RuntimeException('release check: syntax error in ' . substr($f->getPathname(), strlen($dir) + 1)
                        . ' line ' . $e->getLine());
                }
            }
        }
    }

    // ------------------------------------------------------------------ layout

    /** Running version from ~/medmanager-cloud/current, or null. */
    public static function current(string $home): ?string
    {
        $v = trim((string) @file_get_contents("$home/current"));
        return self::isVersion($v) && is_dir("$home/releases/$v") ? $v : null;
    }

    /** Points "current" at $version: write a temp file, then rename() over the old one (atomic on one filesystem). */
    public static function point(string $home, string $version): void
    {
        if (!self::isVersion($version) || !is_file("$home/releases/$version/public/index.php")) {
            throw new \RuntimeException("cannot switch to $version: not unpacked");
        }
        $tmp = "$home/current.tmp-" . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $version . "\n") === false || !@rename($tmp, "$home/current")) {
            @unlink($tmp);
            throw new \RuntimeException("cannot write $home/current");
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate("$home/current", true);
        }
    }

    /**
     * Downloads, checks, unpacks and switches to the PHP release of $latest. Returns the new release folder.
     * Does not smoke-check or roll back: the caller does (it knows the server's address).
     */
    public static function install(string $home, array $latest, string $base = self::BASE_URL): string
    {
        $v = $latest['version'];
        $asset = self::asset($latest, 'php');
        if (!is_dir("$home/releases") && !@mkdir("$home/releases", 0755, true)) {
            throw new \RuntimeException("cannot create $home/releases");
        }
        $dir = "$home/releases/$v";
        if (is_dir($dir) && self::current($home) !== $v) {
            self::removeTree($dir); // left over from an attempt that failed
        }
        if (!is_dir($dir)) {
            $zip = "$home/releases/.download-" . bin2hex(random_bytes(4)) . '.zip';
            try {
                self::download($base, $latest, $asset, $zip);
                self::unpack($zip, $dir, 'medmanager-cloud-' . $v);
            } finally {
                @unlink($zip);
            }
        }
        self::check($dir, $v);
        return $dir;
    }

    /** Keeps the current release and the $keep newest older ones; removes the rest. @return string[] removed versions */
    public static function prune(string $home, int $keep = 2): array
    {
        $cur = self::current($home);
        $vs = [];
        foreach (glob("$home/releases/*", GLOB_ONLYDIR) ?: [] as $d) {
            $v = basename($d);
            if (self::isVersion($v) && $v !== $cur) {
                $vs[] = $v;
            }
        }
        usort($vs, [self::class, 'compare']);
        $vs = array_reverse($vs);
        $older = array_values(array_filter($vs, fn($v) => $cur === null || self::compare($v, $cur) < 0));
        $remove = array_merge(array_slice($older, $keep), array_values(array_diff($vs, $older))); // newer ones failed
        foreach ($remove as $v) {
            self::removeTree("$home/releases/$v");
        }
        return $remove;
    }

    /** Entry shims in ~/medmanager-cloud/ that cron runs: they stay put while "current" moves. */
    public static function writeEntryShims(string $home): void
    {
        foreach (['cron' => 'Hourly cleanup', 'update' => 'Update check (signed releases)'] as $name => $what) {
            $code = "<?php\n// MedManager Cloud: $what. Runs bin/$name.php of the current release (see ./current).\n"
                . "\$v = trim((string) @file_get_contents(__DIR__ . '/current'));\n"
                . "if (!preg_match('/^\\d+\\.\\d+\\.\\d+\$/D', \$v) || !is_file(\$f = __DIR__ . \"/releases/\$v/bin/$name.php\")) {\n"
                . "    fwrite(STDERR, \"MedManager Cloud: no current release in \" . __DIR__ . \"\\n\");\n    exit(1);\n}\n"
                . "require \$f;\n";
            self::writeFile("$home/$name.php", $code, 0644);
        }
    }

    /** The docroot index.php: requires public/index.php of the current release. */
    public static function docrootIndex(string $home): string
    {
        $h = var_export($home, true);
        return "<?php\n// MedManager Cloud Connect server (installed by mminstall.cpanel.php; updates: $home/update.php).\n"
            . "// Runs public/index.php of the release named in $home/current.\n"
            . "\$home = $h;\n"
            . "\$v = trim((string) @file_get_contents(\$home . '/current'));\n"
            . "if (!preg_match('/^\\d+\\.\\d+\\.\\d+\$/D', \$v) || !is_file(\$f = \$home . '/releases/' . \$v . '/public/index.php')) {\n"
            . "    http_response_code(503);\n    header('Content-Type: application/json; charset=utf-8');\n"
            . "    echo '{\"error\":\"server_error\",\"message\":\"no current release\"}';\n    exit;\n}\n"
            . "require \$f;\n";
    }

    /**
     * The docroot .htaccess: public/.htaccess without the original host's Let's Encrypt rule, with RewriteBase. No
     * "Options -Indexes": hosts whose AllowOverride leaves out Options answer 500 for the whole folder because of it,
     * and the catch-all 404 rule already hides a listing.
     */
    public static function docrootHtaccess(string $base, bool $forceHttps): string
    {
        $base = '/' . trim($base, '/') . '/';
        $base = $base === '//' ? '/' : $base;
        return "# MedManager Cloud Connect server: only /v1/ is answered (by index.php); everything else is 404.\n"
            . "RewriteEngine On\nRewriteBase $base\n"
            . ($forceHttps ? "RewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n" : '')
            . "RewriteRule ^index\\.php$ - [L]\nRewriteRule ^v1/ index.php [L]\nRewriteRule .* - [R=404,L]\n"
            . "SetEnvIf Authorization \"(.*)\" HTTP_AUTHORIZATION=\$1\n";
    }

    /**
     * Switches to an installed release and checks it; switches back on failure. $smoke is called after the switch
     * and returns null when the server answers, else a reason. @return string|null null on success, else the reason
     */
    public static function activate(string $home, string $version, ?callable $smoke): ?string
    {
        $prev = self::current($home);
        self::point($home, $version);
        $err = $smoke === null ? null : $smoke($version);
        if ($err !== null && $prev !== null && $prev !== $version) {
            self::point($home, $prev);
        }
        return $err;
    }

    /**
     * GET <publicUrl>/v1/server: 200, JSON, and "release" equal to $version when the server reports one.
     * @return string|null null when fine, else the reason
     */
    public static function smoke(string $publicUrl, string $version, int $tries = 3): ?string
    {
        $err = null;
        for ($i = 0; $i < $tries; $i++) {
            if ($i > 0) {
                sleep(3);
            }
            try {
                $j = json_decode(self::http(rtrim($publicUrl, '/') . '/v1/server', 65536, 30), true);
                if (!is_array($j) || !isset($j['version'])) {
                    $err = 'GET /v1/server did not answer like a Cloud Connect server';
                } elseif (isset($j['release']) && $j['release'] !== $version) {
                    $err = "GET /v1/server reports release {$j['release']}, expected $version";
                } else {
                    return null;
                }
            } catch (\Throwable $e) {
                $err = $e->getMessage();
            }
        }
        return $err;
    }

    // ------------------------------------------------------------------ the cron update run

    /**
     * One update run (bin/update.php). Quiet when there is nothing to do; otherwise returns one short summary for
     * cron's mail. Config: auto_update (default true), auto_update_level ('patch'|'minor'|'major', default 'minor'),
     * public_url (for the check after the switch), update_url (another release address; the signature is still
     * required). State (last notice, failed versions) is kept in ~/medmanager-cloud/update-state.json.
     * @return array{0:int,1:string} exit code and output
     */
    public static function runUpdate(string $home, array $config, string $base = self::BASE_URL, string $publicPem = self::PUBLIC_KEY,
        ?int $now = null): array
    {
        $now ??= time();
        $installed = self::current($home);
        if ($installed === null) {
            return [1, "MedManager Cloud update: no current release in $home (install with mminstall.cpanel.php).\n"];
        }
        $lock = @fopen("$home/update.lock", 'c');
        if ($lock === false) {
            return [1, "MedManager Cloud update: cannot open $home/update.lock.\n"];
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            return [0, '']; // another run is busy
        }
        $statePath = "$home/update-state.json";
        $state = json_decode((string) @file_get_contents($statePath), true);
        $state = is_array($state) ? $state : [];
        $save = function () use (&$state, $statePath, $now): void {
            $state['checked'] = $now;
            try {
                self::writeFile($statePath, json_encode($state, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n", 0600);
            } catch (\Throwable) {
                // only bookkeeping
            }
        };
        try {
            $latest = self::fetchLatest($base, $publicPem);
            $v = $latest['version'];
            if (self::compare($v, $installed) <= 0) {
                $save();
                return [0, ''];
            }
            $auto = ($config['auto_update'] ?? true) !== false;
            $level = (string) ($config['auto_update_level'] ?? 'minor');
            if (!in_array($level, ['patch', 'minor', 'major'], true)) {
                $level = 'minor';
            }
            if (!$auto || !self::allowed($installed, $v, $level)) {
                $msg = '';
                if (($state['notified'] ?? '') !== $v) { // say so once per version, not on every run
                    $state['notified'] = $v;
                    $why = $auto ? "auto_update_level is '$level'" : 'auto_update is off';
                    $msg = "MedManager Cloud $v is available (running $installed; not installed because $why).\n"
                        . "To install it now: php $home/update.php --force\n";
                }
                if (!($config['__force'] ?? false)) {
                    $save();
                    return [0, $msg];
                }
            }
            $min = (string) ($latest['min_php'] ?? '8.1');
            if (version_compare(PHP_VERSION, $min, '<')) {
                $msg = '';
                if (($state['php_notice'] ?? '') !== $v) {
                    $state['php_notice'] = $v;
                    $msg = "MedManager Cloud $v needs PHP $min or later; cron runs PHP " . PHP_VERSION . ". Still on $installed.\n";
                }
                $save();
                return [$msg === '' ? 0 : 1, $msg];
            }
            $failedAt = (int) ($state['failed'][$v] ?? 0);
            if ($failedAt > 0 && $now - $failedAt < 86400 && !($config['__force'] ?? false)) {
                $save();
                return [0, '']; // failed less than a day ago: try again later, quietly
            }
            $publicUrl = rtrim((string) ($config['public_url'] ?? ''), '/');
            self::install($home, $latest, $base);
            $smoke = $publicUrl === '' ? null : fn(string $ver) => self::smoke($publicUrl, $ver);
            $err = self::activate($home, $v, $smoke);
            if ($err !== null) {
                self::removeTree("$home/releases/$v"); // switched back: the failed release isn't kept
                $state['failed'][$v] = $now;
                $save();
                return [1, "MedManager Cloud update to $v failed: the server did not answer after the switch ($err). "
                    . "Switched back to $installed.\n"];
            }
            unset($state['failed'][$v], $state['notified'], $state['php_notice']);
            self::writeEntryShims($home);
            self::prune($home, 2);
            $save();
            return [0, "MedManager Cloud updated from $installed to $v." . ($publicUrl === ''
                ? " (No public_url in the config, so the server was not checked over HTTP.)" : '') . "\n"];
        } catch (\Throwable $e) {
            if (isset($v) && self::isVersion($v) && self::current($home) !== $v) {
                self::removeTree("$home/releases/$v"); // a download or check that failed leaves nothing behind
            }
            $key = 'error:' . $e->getMessage();
            $msg = '';
            if (($state['last_error'] ?? '') !== $key || $now - (int) ($state['last_error_at'] ?? 0) >= 86400) {
                $state['last_error'] = $key; // the same error is reported at most once a day
                $state['last_error_at'] = $now;
                $msg = 'MedManager Cloud update check failed: ' . $e->getMessage() . " (still on $installed).\n";
            }
            $save();
            return [$msg === '' ? 0 : 1, $msg];
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    // ------------------------------------------------------------------ files

    /** Writes a file through a temp file and rename(), with the given mode. */
    public static function writeFile(string $path, string $data, int $mode): void
    {
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
        $old = umask(0077);
        try {
            if (@file_put_contents($tmp, $data) !== strlen($data)) {
                @unlink($tmp);
                throw new \RuntimeException("cannot write $path");
            }
        } finally {
            umask($old);
        }
        @chmod($tmp, $mode);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException("cannot write $path");
        }
    }

    public static function removeTree(string $dir): void
    {
        if (is_link($dir) || is_file($dir)) {
            @unlink($dir);
            return;
        }
        if (!is_dir($dir)) {
            return;
        }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) {
            $f->isDir() && !$f->isLink() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($dir);
    }
}

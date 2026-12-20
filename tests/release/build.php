<?php
// Test helper: builds release zips and latest.json the way tools/Publish-CloudRelease.ps1 does (same manifest),
// signed with a TEST key, into a fake GitHub release folder for tests/release/run.php.
//   php tests/release/build.php <out dir> <version> <test private key PEM> [--from <tree dir>]
// Layout written: <out>/latest/download/latest.json(.sig) and <out>/download/v<version>/<zips>.
declare(strict_types=1);

function build_release(string $root, string $out, string $version, string $privPem, ?callable $edit = null, ?string $minPhp = '8.1'): array
{
    $m = json_decode((string) file_get_contents("$root/tools/release-manifest.json"), true);
    $assets = [];
    @mkdir("$out/download/v$version", 0755, true);
    @mkdir("$out/latest/download", 0755, true);
    foreach (['php', 'wordpress'] as $kind) { // the installer is added as a plain file below
        $spec = $m[$kind];
        $files = [];
        foreach ($spec['map'] as [$src, $dst]) {
            if (str_ends_with($src, '/')) {
                $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator("$root/$src", FilesystemIterator::SKIP_DOTS));
                foreach ($it as $f) {
                    $rel = substr($f->getPathname(), strlen("$root/$src"));
                    $files[$dst . $rel] = (string) file_get_contents($f->getPathname());
                }
            } else {
                $files[$dst] = (string) file_get_contents("$root/$src");
            }
        }
        $files['VERSION'] = $version . "\n";
        if (isset($files['server/VERSION'])) {
            $files['server/VERSION'] = $version . "\n";
        }
        foreach ($files as $k => $v) {
            if ($kind === 'wordpress' && preg_match('/\.(php|txt|md)$/', $k)) {
                $files[$k] = str_replace('@@VERSION@@', $version, $v);
            }
        }
        if ($edit) {
            $files = $edit($kind, $files);
        }
        ksort($files);
        $name = str_replace('{version}', $version, $spec['zip']);
        $top = str_replace('{version}', $version, $spec['top']);
        $path = "$out/download/v$version/$name";
        @unlink($path);
        $z = new ZipArchive();
        $z->open($path, ZipArchive::CREATE);
        foreach ($files as $k => $v) {
            $z->addFromString("$top/$k", $v);
        }
        $z->close();
        $assets[] = ['kind' => $kind, 'name' => $name, 'size' => filesize($path), 'sha256' => hash_file('sha256', $path)];
    }
    copy("$root/mminstall.cpanel.php", "$out/download/v$version/mminstall.cpanel.php");
    $assets[] = ['kind' => 'installer', 'name' => 'mminstall.cpanel.php', 'size' => filesize("$root/mminstall.cpanel.php"),
        'sha256' => hash_file('sha256', "$root/mminstall.cpanel.php")];
    $latest = ['version' => $version, 'published' => gmdate('Y-m-d\TH:i:s\Z')] + ($minPhp ? ['min_php' => $minPhp] : []) + ['assets' => $assets];
    $json = json_encode($latest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
    openssl_sign($json, $sig, $privPem, OPENSSL_ALGO_SHA256);
    file_put_contents("$out/download/v$version/latest.json", $json);
    file_put_contents("$out/download/v$version/latest.json.sig", base64_encode($sig));
    return $latest;
}

/** Makes <version> the "latest" release of the fake GitHub folder. */
function publish_latest(string $out, string $version): void
{
    copy("$out/download/v$version/latest.json", "$out/latest/download/latest.json");
    copy("$out/download/v$version/latest.json.sig", "$out/latest/download/latest.json.sig");
}

if (PHP_SAPI === 'cli' && realpath($argv[0] ?? '') === __FILE__) {
    [, $out, $version, $keyFile] = $argv + [null, null, null, null];
    if (!$out || !$version || !$keyFile) {
        fwrite(STDERR, "usage: php tests/release/build.php <out dir> <version> <test private key PEM>\n");
        exit(2);
    }
    build_release(dirname(__DIR__, 2), $out, $version, (string) file_get_contents($keyFile));
    publish_latest($out, $version);
    echo "built $version in $out\n";
}

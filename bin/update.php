<?php
// Update check for a release install (mminstall.cpanel.php), from cron every few hours:
//   php ~/medmanager-cloud/update.php            (that entry shim runs this file of the current release)
//   php ~/medmanager-cloud/update.php --force    install a newer release even if auto_update / auto_update_level say no
// Downloads the signed latest.json from the GitHub release, checks the signature, and installs a newer release into
// ~/medmanager-cloud/releases/<version>/, switches, checks GET /v1/server, and switches back if that fails.
// Prints nothing when there is nothing to do (cron mails any output). Config options: see Release::runUpdate().
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}
require dirname(__DIR__) . '/src/bootstrap.php';
require_once dirname(__DIR__) . '/src/Release.php';

use MmCloud\Release;

// This file lives in <home>/releases/<version>/bin/; a git checkout has no releases layout.
$home = dirname(__DIR__, 3);
if (basename(dirname(__DIR__, 2)) !== 'releases' || !is_file("$home/current")) {
    fwrite(STDERR, "update.php works only in a release install (~/medmanager-cloud/releases/<version>/, made by mminstall.cpanel.php).\n"
        . "A Git deploy updates with git pull (cPanel: Git Version Control > Update from Remote).\n");
    exit(1);
}
try {
    $config = \MmCloud\config();
} catch (\Throwable $e) {
    fwrite(STDOUT, 'MedManager Cloud update: cannot read the config (' . \MmCloud\configPath() . ").\n");
    exit(1);
}
$config['__force'] = in_array('--force', $argv ?? [], true);
[$code, $out] = Release::runUpdate($home, $config, (string) ($config['update_url'] ?? Release::BASE_URL));
echo $out;
exit($code);

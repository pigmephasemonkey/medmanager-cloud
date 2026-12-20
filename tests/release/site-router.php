<?php
// Router for the test site of tests/release/installer.php: sends /<folder>/... to <SITE_DIR>/<folder>/index.php
// (what the docroot .htaccess does on Apache), and / to <SITE_DIR>/index.php.
$site = getenv('SITE_DIR');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (preg_match('#^/([A-Za-z0-9_-]+)/v1/#', $path, $m) && is_file("$site/$m[1]/index.php")) {
    require "$site/$m[1]/index.php";
} elseif (str_starts_with($path, '/v1/') && is_file("$site/index.php")) {
    require "$site/index.php";
} else {
    http_response_code(404);
}

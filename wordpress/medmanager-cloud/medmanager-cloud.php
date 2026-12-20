<?php
/**
 * Plugin Name:       MedManager Cloud
 * Plugin URI:        https://github.com/pigmephasemonkey/medmanager-cloud
 * Description:       Runs a MedManager Cloud Connect sync server on this site, in its own folder (/mmcloud/ by default) that WordPress does not load for. The server only relays end-to-end encrypted packets between your devices.
 * Version:           @@VERSION@@
 * Requires at least: 5.9
 * Requires PHP:      8.1
 * Author:            MedManager
 * Update URI:        https://github.com/pigmephasemonkey/medmanager-cloud
 * Text Domain:       medmanager-cloud
 *
 * How it works (details in readme.txt):
 * - On activation it writes <site root>/<folder>/index.php and .htaccess. Apache applies the deepest folder's
 *   rewrite rules and doesn't inherit WordPress's, so requests to /<folder>/v1/* run the bundled server code
 *   (server/src/) without loading WordPress. Deactivating removes the folder.
 * - The server's config (database details and keys) is a PHP file outside the web root when the folder above the
 *   site is writable, else in wp-content/uploads/medmanager-cloud-private/ behind a deny-all .htaccess.
 * - Updates come from the same signed GitHub releases as the PHP server: latest.json is checked against the
 *   release key (server/src/Release.php) before WordPress is offered the update, and again before the zip is used.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('MMCC_WP_FILE', __FILE__);
define('MMCC_WP_DIR', __DIR__);
define('MMCC_WP_SERVER', __DIR__ . '/server');

require_once __DIR__ . '/includes/class-mmcc-wp.php';

register_activation_hook(__FILE__, array('MMCC_WP', 'activate'));
register_deactivation_hook(__FILE__, array('MMCC_WP', 'deactivate'));
MMCC_WP::init();
if (is_admin()) {
    require_once __DIR__ . '/includes/class-mmcc-wp-admin.php';
    MMCC_WP_Admin::init();
}

<?php
/**
 * Deleting the plugin: removes the server folder and the plugin's settings. The server's tables and its config file
 * (database details and keys) stay unless "delete data" was ticked in Settings > MedManager Cloud, so installing the
 * plugin again carries on with the same devices.
 */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}
define('MMCC_WP_FILE', __DIR__ . '/medmanager-cloud.php');
define('MMCC_WP_DIR', __DIR__);
define('MMCC_WP_SERVER', __DIR__ . '/server');
require_once __DIR__ . '/includes/class-mmcc-wp.php';

MMCC_WP::remove_folder();
wp_clear_scheduled_hook('mmcc_cleanup');
wp_clear_scheduled_hook('mmcc_update_check');

if ((int) get_option('mmcc_delete_data', 0) === 1) {
    $c = MMCC_WP::config();
    if (is_array($c) && !empty($c['dsn']) && is_file(MMCC_WP_SERVER . '/src/Db.php')) {
        require_once MMCC_WP_SERVER . '/src/Db.php';
        try {
            $db = new PDO($c['dsn'], $c['user'], $c['pass'], array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION));
            $prefix = (string) ($c['table_prefix'] ?? '');
            // Only tables that are this server's: the name, and a column only ours has (a separate database without a
            // prefix may hold another program's "devices" or "tokens").
            $has = $db->prepare('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?');
            foreach (\MmCloud\PrefixedPdo::TABLES as $t) {
                $own = \MmCloud\PrefixedPdo::OWN_COLUMNS[$t] ?? null;
                $has->execute(array($prefix . $t, (string) $own));
                if ($own !== null && (int) $has->fetchColumn() === 1) {
                    $db->exec('DROP TABLE IF EXISTS `' . $prefix . $t . '`');
                }
            }
        } catch (Throwable $e) {
            error_log('MedManager Cloud uninstall: could not drop the tables: ' . $e->getMessage());
        }
    }
    $p = MMCC_WP::config_path();
    if ($p !== '' && is_file($p)) {
        @unlink($p);
    }
    foreach (array('mmcc_config_path', 'mmcc_config_outside', 'mmcc_db_mode') as $o) {
        delete_option($o);
    }
}
foreach (array('mmcc_folder', 'mmcc_auto_update_level', 'mmcc_delete_data', 'mmcc_latest', 'mmcc_last_cleanup', 'mmcc_folder_error',
    'mmcc_update_error', 'mmcc_scheme') as $o) {
    delete_option($o);
}

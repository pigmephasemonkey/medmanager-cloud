<?php
/**
 * MedManager Cloud plugin core: config file, the server folder, timers and signed updates.
 */

if (!defined('ABSPATH')) {
    exit;
}

final class MMCC_WP
{
    const SLUG = 'medmanager-cloud';
    const MARK = 'WordPress plugin "MedManager Cloud"';
    const LEVELS = array('patch', 'minor', 'major');

    public static function init()
    {
        add_action('mmcc_cleanup', array(__CLASS__, 'cron_cleanup'));
        add_action('mmcc_update_check', array(__CLASS__, 'cron_update_check'));
        add_filter('update_plugins_github.com', array(__CLASS__, 'update_info'), 10, 3);
        add_filter('upgrader_pre_download', array(__CLASS__, 'pre_download'), 10, 4);
        add_filter('auto_update_plugin', array(__CLASS__, 'auto_update'), 10, 2);
        add_filter('plugins_api', array(__CLASS__, 'plugins_api'), 10, 3);
        add_action('upgrader_process_complete', array(__CLASS__, 'after_upgrade'), 10, 2);
    }

    // ------------------------------------------------------------------ basics

    public static function basename()
    {
        return plugin_basename(MMCC_WP_FILE);
    }

    /** Server release bundled with this copy of the plugin (server/VERSION), or ''. */
    public static function version()
    {
        $v = trim((string) @file_get_contents(MMCC_WP_SERVER . '/VERSION'));
        return preg_match('/^\d+\.\d+\.\d+$/', $v) ? $v : '';
    }

    public static function server_ok()
    {
        return is_file(MMCC_WP_SERVER . '/src/bootstrap.php') && is_file(MMCC_WP_SERVER . '/src/Release.php');
    }

    public static function load_release()
    {
        if (!class_exists('MmCloud\\Release', false)) {
            require_once MMCC_WP_SERVER . '/src/Release.php';
        }
    }

    public static function folder()
    {
        $f = (string) get_option('mmcc_folder', 'mmcloud');
        return preg_match('/^[A-Za-z0-9_-]{1,40}$/', $f) ? $f : 'mmcloud';
    }

    /** Filesystem root of the site's home URL (WordPress may live in a subfolder of it). */
    public static function site_root()
    {
        if (!function_exists('get_home_path')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        return rtrim(get_home_path(), '/');
    }

    public static function folder_path($folder = null)
    {
        return self::site_root() . '/' . ($folder === null ? self::folder() : $folder);
    }

    /**
     * https or http for the server address, kept in an option: home_url() follows the scheme of the current request,
     * so on a site whose "home" is http:// but that is also served over https the address (public_url, which move
     * orders name) flipped with whichever admin page loaded last. Once https, it stays https.
     */
    public static function scheme()
    {
        $s = (string) get_option('mmcc_scheme', '');
        $home = (string) get_option('home', home_url('/'));
        $https = strpos($home, 'https://') === 0 || (function_exists('is_ssl') && is_ssl());
        if ($s !== 'https' && ($https || $s === '')) {
            $s = $https ? 'https' : 'http';
            update_option('mmcc_scheme', $s, false);
        }
        return $s;
    }

    /** The address to enter in MedManager's Cloud Connect: the site's stored home address, the folder, and scheme(). */
    public static function server_url($folder = null)
    {
        $home = rtrim((string) get_option('home', home_url('/')), '/');
        return preg_replace('#^https?://#i', self::scheme() . '://', $home) . '/' . ($folder === null ? self::folder() : $folder);
    }

    public static function level()
    {
        $l = (string) get_option('mmcc_auto_update_level', 'minor');
        return in_array($l, self::LEVELS, true) ? $l : 'minor';
    }

    // ------------------------------------------------------------------ config file

    public static function config_path()
    {
        return (string) get_option('mmcc_config_path', '');
    }

    public static function config()
    {
        $p = self::config_path();
        if ($p === '' || !is_file($p)) {
            return null;
        }
        $c = include $p;
        return is_array($c) ? $c : null;
    }

    /**
     * Where a new config goes: the folder above the site root when it is writable and outside the document root,
     * else wp-content/uploads/medmanager-cloud-private/ with a deny-all .htaccess (the file is PHP that returns an
     * array, so even a direct request prints nothing). @return array [path, outside web root?]
     */
    public static function choose_config_path()
    {
        $name = 'medmanager-cloud-wp-' . substr(hash('sha256', ABSPATH . wp_salt('auth')), 0, 12) . '.php';
        $docroot = realpath(isset($_SERVER['DOCUMENT_ROOT']) && $_SERVER['DOCUMENT_ROOT'] !== '' ? $_SERVER['DOCUMENT_ROOT'] : ABSPATH);
        $above = realpath(dirname(self::site_root()));
        if ($above && $docroot && strpos($above . '/', rtrim($docroot, '/') . '/') !== 0 && @is_writable($above)) {
            return array($above . '/' . $name, true);
        }
        $up = wp_upload_dir(null, false);
        $dir = rtrim($up['basedir'], '/') . '/medmanager-cloud-private';
        if (!is_dir($dir)) {
            wp_mkdir_p($dir);
        }
        @file_put_contents("$dir/.htaccess", "# MedManager Cloud: private files.\nRequire all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        @file_put_contents("$dir/index.php", "<?php\n// Silence.\n");
        return array("$dir/config-" . wp_generate_password(16, false) . '.php', false);
    }

    public static function write_config(array $c)
    {
        $path = self::config_path();
        if ($path === '' || (!is_file($path) && !is_writable(dirname($path)))) {
            list($path, $outside) = self::choose_config_path();
            update_option('mmcc_config_path', $path, false);
            update_option('mmcc_config_outside', $outside ? 1 : 0, false);
        }
        $code = "<?php\n// MedManager Cloud Connect server config (WordPress plugin \"MedManager Cloud\"). Written by the plugin.\n"
            . "// Keep a copy of server_key: without it, stored recovery backups can't be opened.\n"
            . 'return ' . var_export($c, true) . ";\n";
        $tmp = $path . '.tmp-' . wp_generate_password(8, false);
        $old = umask(0077);
        $ok = @file_put_contents($tmp, $code) === strlen($code);
        umask($old);
        if (!$ok || !@rename($tmp, $path)) {
            @unlink($tmp);
            return new WP_Error('mmcc_config', sprintf('Could not write the config file %s.', $path));
        }
        @chmod($path, 0600);
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
        return true;
    }

    /** Database settings from wp-config.php: DSN parts, credentials and a table prefix. */
    public static function wordpress_db()
    {
        global $wpdb;
        $host = DB_HOST;
        $port = null;
        $socket = null;
        if (method_exists($wpdb, 'parse_db_host')) {
            $p = $wpdb->parse_db_host(DB_HOST);
            if (is_array($p)) {
                list($host, $port, $socket) = $p;
            }
        }
        $dsn = 'mysql:' . ($socket ? 'unix_socket=' . $socket : 'host=' . ($host ?: 'localhost') . ($port ? ';port=' . (int) $port : ''))
            . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $prefix = $wpdb->prefix . 'mmcc_';
        if (!preg_match('/^[A-Za-z0-9_]{1,32}$/', $prefix)) {
            // A prefix of its own for this site, never a shared "mmcc_": two sites in one database would share tables
            $prefix = 'mmcc' . substr(hash('sha256', (string) $wpdb->prefix), 0, 8) . '_';
        }
        return array('dsn' => $dsn, 'user' => DB_USER, 'pass' => DB_PASSWORD, 'table_prefix' => $prefix);
    }

    public static function b64u($bin)
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function new_move_key()
    {
        $k = @openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'));
        if ($k === false || !openssl_pkey_export($k, $pem) || strpos($pem, 'BEGIN PRIVATE KEY') === false) {
            return '';
        }
        return self::b64u(base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $pem)));
    }

    /**
     * Makes sure the config exists and is current: keys are made once and never replaced; in "wordpress" database
     * mode the database details follow wp-config.php; public_url follows the folder. @return true|WP_Error
     */
    public static function ensure_config()
    {
        $c = self::config();
        $new = $c === null;
        $c = is_array($c) ? $c : array();
        $want = $c;
        if (get_option('mmcc_db_mode', 'wordpress') === 'wordpress') {
            $db = self::wordpress_db();
            if (!empty($c['table_prefix'])) {
                unset($db['table_prefix']); // the tables are where they were made: a prefix, once set, stays
            }
            $want = array_merge($want, $db);
        }
        foreach (array('server_key', 'cron_key') as $k) {
            if (empty($want[$k])) {
                $want[$k] = self::b64u(random_bytes(32));
            }
        }
        if (empty($want['move_key'])) {
            $mk = self::new_move_key();
            if ($mk !== '') {
                $want['move_key'] = $mk;
            }
        }
        $want['public_url'] = self::server_url();
        if (!$new && $want === $c) {
            return true;
        }
        return self::write_config($want);
    }

    // ------------------------------------------------------------------ the server folder

    public static function index_code()
    {
        $cfg = var_export(self::config_path(), true);
        $boot = var_export(MMCC_WP_SERVER . '/src/bootstrap.php', true);
        return "<?php\n// MedManager Cloud Connect server (" . self::MARK . "). WordPress does not load here.\n"
            . "// Written by the plugin and rewritten when its settings change; removed when it is deactivated.\n"
            . "putenv('MMCC_CONFIG=' . $cfg);\n"
            . "\$f = $boot;\n"
            . "if (!is_file(\$f)) {\n    http_response_code(503);\n    header('Content-Type: application/json; charset=utf-8');\n"
            . "    echo '{\"error\":\"server_error\",\"message\":\"server files missing (plugin being updated?)\"}';\n    exit;\n}\n"
            . "require \$f;\n\\MmCloud\\serve();\n";
    }

    public static function htaccess_code($folder = null)
    {
        $base = (string) parse_url(self::server_url($folder), PHP_URL_PATH);
        $base = '/' . trim($base, '/') . '/';
        $https = self::scheme() === 'https';
        return "# MedManager Cloud Connect server (" . self::MARK . "): only /v1/ is answered, by index.php.\n"
            . "# WordPress's rewrite rules don't apply in this folder, so WordPress doesn't load for these requests.\n"
            . "RewriteEngine On\nRewriteBase $base\n"
            . ($https ? "RewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n" : '')
            . "RewriteRule ^index\\.php$ - [L]\nRewriteRule ^v1/ index.php [L]\nRewriteRule .* - [R=404,L]\n"
            . "SetEnvIf Authorization \"(.*)\" HTTP_AUTHORIZATION=\$1\n";
    }

    /** Writes the folder's index.php and .htaccess when they differ. @return true|WP_Error */
    public static function ensure_folder()
    {
        $dir = self::folder_path();
        if (is_dir($dir)) {
            $idx = (string) @file_get_contents("$dir/index.php");
            $ours = is_file("$dir/index.php") && strpos($idx, self::MARK) !== false;
            // Not ours: only an empty folder is taken (its .htaccess would be replaced and its files hidden by the 404 rule)
            $others = array_diff((array) @scandir($dir), array('.', '..'));
            if (strpos((string) @file_get_contents("$dir/.htaccess"), self::MARK) !== false) {
                $others = array_diff($others, array('.htaccess'));
            }
            if (!$ours && $others !== array()) {
                return new WP_Error('mmcc_folder', sprintf('The folder %s exists and is not the plugin\'s. Choose another folder name in Settings > MedManager Cloud.', $dir));
            }
        } elseif (!wp_mkdir_p($dir)) {
            return new WP_Error('mmcc_folder', sprintf('Could not create the folder %s.', $dir));
        }
        foreach (array('index.php' => self::index_code(), '.htaccess' => self::htaccess_code()) as $name => $code) {
            if ((string) @file_get_contents("$dir/$name") !== $code && @file_put_contents("$dir/$name", $code) !== strlen($code)) {
                return new WP_Error('mmcc_folder', sprintf('Could not write %s.', "$dir/$name"));
            }
        }
        return self::fix_modes($dir);
    }

    /**
     * Sets the server folder to 0755 and its files to 0644, as WordPress does for its own files. PHP makes them with
     * the PHP user's umask and group, and on hosts such as Plesk (umask 027, group psacln) that gives 0750/0640, which
     * the web server (group psaserv) can't enter: every request to the folder is answered 403 Forbidden.
     * @return true|WP_Error
     */
    public static function fix_modes($dir)
    {
        $want = array($dir => 0755, "$dir/index.php" => 0644, "$dir/.htaccess" => 0644);
        foreach ($want as $path => $mode) {
            clearstatcache(true, $path);
            $have = @fileperms($path);
            if ($have !== false && ($have & 0777) !== $mode) {
                @chmod($path, $mode);
                clearstatcache(true, $path);
                $have = @fileperms($path);
            }
            // Only fail when the web server still can't read it: a host may keep stricter modes that work for it.
            $need = $path === $dir ? 0005 : 0004;
            if ($have === false || ($have & $need) !== $need) {
                return new WP_Error('mmcc_folder', sprintf('Could not set %s to %o, so the web server may answer 403 Forbidden for the server folder. Set the folder to 755 and its files to 644 in the hosting panel.', $path, $mode));
            }
        }
        return true;
    }

    /** Removes a server folder, but only the plugin's own files in it. */
    public static function remove_folder($folder = null)
    {
        $dir = self::folder_path($folder);
        if (!is_dir($dir) || strpos((string) @file_get_contents("$dir/index.php"), self::MARK) === false) {
            return;
        }
        @unlink("$dir/index.php");
        if (strpos((string) @file_get_contents("$dir/.htaccess"), self::MARK) !== false) {
            @unlink("$dir/.htaccess");
        }
        @rmdir($dir);
    }

    // ------------------------------------------------------------------ activation

    public static function activate($network_wide = false)
    {
        if (is_multisite() && $network_wide) {
            wp_die('MedManager Cloud runs on a single site: activate it on one site of the network, not network-wide.');
        }
        if (version_compare(PHP_VERSION, '8.1', '<')) {
            wp_die('MedManager Cloud needs PHP 8.1 or later.');
        }
        if (!self::server_ok()) {
            wp_die('The server files (server/) are missing. Install the plugin from the release zip medmanager-cloud-wordpress-<version>.zip.');
        }
        add_option('mmcc_folder', 'mmcloud');
        add_option('mmcc_db_mode', 'wordpress');
        add_option('mmcc_auto_update_level', 'minor');
        $r = self::ensure_config();
        if (is_wp_error($r)) {
            wp_die(esc_html($r->get_error_message()));
        }
        $r = self::ensure_folder();
        if (is_wp_error($r)) {
            update_option('mmcc_folder_error', $r->get_error_message(), false);
        } else {
            delete_option('mmcc_folder_error');
        }
        if (!wp_next_scheduled('mmcc_cleanup')) {
            wp_schedule_event(time() + 300, 'hourly', 'mmcc_cleanup');
        }
        if (!wp_next_scheduled('mmcc_update_check')) {
            wp_schedule_event(time() + 600, 'twicedaily', 'mmcc_update_check');
        }
    }

    public static function deactivate()
    {
        self::remove_folder();
        wp_clear_scheduled_hook('mmcc_cleanup');
        wp_clear_scheduled_hook('mmcc_update_check');
    }

    // ------------------------------------------------------------------ server calls

    /** Runs a callable with the server loaded and its config selected. */
    public static function with_server($fn)
    {
        if (!self::server_ok() || self::config_path() === '') {
            return new WP_Error('mmcc_server', 'The server files or the config are missing.');
        }
        putenv('MMCC_CONFIG=' . self::config_path());
        require_once MMCC_WP_SERVER . '/src/bootstrap.php';
        try {
            return $fn();
        } catch (Throwable $e) {
            return new WP_Error('mmcc_server', $e->getMessage());
        } finally {
            putenv('MMCC_CONFIG');
        }
    }

    /** Hourly: the same cleanup as bin/cron.php (expired tokens and pairings, packets past 60 days). */
    public static function cron_cleanup()
    {
        $r = self::with_server(function () {
            $c = \MmCloud\config();
            return (new \MmCloud\App(\MmCloud\connect($c), $c))->cleanup();
        });
        update_option('mmcc_last_cleanup', array('at' => time(), 'result' => is_wp_error($r) ? $r->get_error_message() : $r), false);
    }

    // ------------------------------------------------------------------ signed updates

    /** Twice a day: fetch latest.json, check its signature, keep it for WordPress's update check. */
    public static function cron_update_check()
    {
        self::check_latest(true);
    }

    /** @return array|null the signature-checked latest.json (cached for 12 hours unless $fresh) */
    public static function check_latest($fresh = false)
    {
        $state = get_option('mmcc_latest', array());
        if (!$fresh && is_array($state) && isset($state['at']) && time() - $state['at'] < 12 * HOUR_IN_SECONDS) {
            return isset($state['latest']) ? $state['latest'] : null;
        }
        if (!self::server_ok()) {
            return null;
        }
        self::load_release();
        try {
            $latest = \MmCloud\Release::fetchLatest();
            \MmCloud\Release::asset($latest, 'wordpress');
            update_option('mmcc_latest', array('at' => time(), 'latest' => $latest, 'error' => ''), false);
            return $latest;
        } catch (Throwable $e) {
            update_option('mmcc_latest', array('at' => time(), 'latest' => null, 'error' => $e->getMessage()), false);
            return null;
        }
    }

    /** WordPress 5.8+ asks plugins with "Update URI: https://github.com/..." through this filter. */
    public static function update_info($update, $plugin_data, $plugin_file)
    {
        if ($plugin_file !== self::basename()) {
            return $update;
        }
        $latest = self::check_latest();
        if (!$latest) {
            return $update;
        }
        self::load_release();
        $asset = \MmCloud\Release::asset($latest, 'wordpress');
        return array(
            'id' => 'github.com/' . \MmCloud\Release::REPO,
            'slug' => self::SLUG,
            'plugin' => $plugin_file,
            'version' => $latest['version'],
            'url' => 'https://github.com/' . \MmCloud\Release::REPO,
            'package' => \MmCloud\Release::assetUrl(\MmCloud\Release::BASE_URL, $latest, $asset),
            'requires_php' => isset($latest['min_php']) ? $latest['min_php'] : '8.1',
        );
    }

    /**
     * Before WordPress unpacks our package: fetch latest.json again, check its signature, and download the zip
     * ourselves with the SHA-256 check. Any failure stops the update.
     */
    public static function pre_download($reply, $package, $upgrader, $hook_extra = array())
    {
        self::load_release();
        $prefix = \MmCloud\Release::BASE_URL . '/download/v';
        if (!is_string($package) || strpos($package, $prefix) !== 0 || !preg_match('#/medmanager-cloud-wordpress-[0-9.]+\.zip$#', $package)) {
            return $reply;
        }
        try {
            $latest = \MmCloud\Release::fetchLatest();
            $asset = \MmCloud\Release::asset($latest, 'wordpress');
            if (\MmCloud\Release::assetUrl(\MmCloud\Release::BASE_URL, $latest, $asset) !== $package) {
                return new WP_Error('mmcc_update', 'The offered MedManager Cloud update is not the current signed release; check for updates again.');
            }
            $tmp = wp_tempnam($asset['name']);
            \MmCloud\Release::download(\MmCloud\Release::BASE_URL, $latest, $asset, $tmp);
            return $tmp;
        } catch (Throwable $e) {
            return new WP_Error('mmcc_update', 'MedManager Cloud update refused: ' . $e->getMessage());
        }
    }

    /** Automatic updates (when turned on for this plugin in the Plugins list) only within the chosen level. */
    public static function auto_update($update, $item)
    {
        if (!is_object($item) || !isset($item->plugin) || $item->plugin !== self::basename() || !$update) {
            return $update;
        }
        self::load_release();
        return \MmCloud\Release::allowed(self::version(), isset($item->new_version) ? (string) $item->new_version : '', self::level());
    }

    public static function plugins_api($result, $action, $args)
    {
        if ($action !== 'plugin_information' || !isset($args->slug) || $args->slug !== self::SLUG) {
            return $result;
        }
        $latest = self::check_latest();
        return (object) array(
            'name' => 'MedManager Cloud',
            'slug' => self::SLUG,
            'version' => $latest ? $latest['version'] : self::version(),
            'homepage' => 'https://github.com/pigmephasemonkey/medmanager-cloud',
            'requires_php' => $latest && isset($latest['min_php']) ? $latest['min_php'] : '8.1',
            'sections' => array(
                'description' => 'Runs a MedManager Cloud Connect sync server on this site. Updates are signed releases from GitHub.',
                'changelog' => 'See <a href="https://github.com/pigmephasemonkey/medmanager-cloud/releases">the releases on GitHub</a>.',
            ),
        );
    }

    /** After an update of this plugin: rewrite the folder files (the server code path stays the same). */
    public static function after_upgrade($upgrader, $options)
    {
        if (!is_array($options) || ($options['type'] ?? '') !== 'plugin') {
            return;
        }
        $plugins = isset($options['plugins']) ? (array) $options['plugins'] : (isset($options['plugin']) ? array($options['plugin']) : array());
        if (in_array(self::basename(), $plugins, true)) {
            delete_option('mmcc_latest');
            self::ensure_config();
            self::ensure_folder();
            self::check_server();
        }
    }

    /**
     * After an update: GET <server address>/v1/server must answer as this release. A failure is kept in the option
     * mmcc_update_error, which the Settings page shows until a later check passes (the cPanel install switches back
     * by itself; here the previous plugin version is in WordPress's own backups or the release list on GitHub).
     * @return string|null null when the server answers, else the reason
     */
    public static function check_server()
    {
        if (!function_exists('wp_remote_get')) {
            return null;
        }
        $want = self::version();
        $err = null;
        $r = wp_remote_get(self::server_url() . '/v1/server', array('timeout' => 15, 'redirection' => 2));
        if (is_wp_error($r)) {
            $err = $r->get_error_message();
        } else {
            $j = json_decode((string) wp_remote_retrieve_body($r), true);
            $code = (int) wp_remote_retrieve_response_code($r);
            if ($code !== 200 || !is_array($j) || !isset($j['version'])) {
                $err = "GET /v1/server answered HTTP $code, not like a Cloud Connect server";
            } elseif ($want !== '' && isset($j['release']) && $j['release'] !== $want) {
                $err = "GET /v1/server reports release {$j['release']}, expected $want";
            }
        }
        if ($err === null) {
            delete_option('mmcc_update_error');
        } else {
            update_option('mmcc_update_error', sprintf('After the update to %s the sync server does not answer: %s', $want, $err), false);
        }
        return $err;
    }
}

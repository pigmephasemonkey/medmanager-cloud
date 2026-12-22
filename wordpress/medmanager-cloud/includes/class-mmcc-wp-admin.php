<?php
/**
 * Settings > MedManager Cloud: status, server address, database, folder, keys, updates, timers.
 */

if (!defined('ABSPATH')) {
    exit;
}

final class MMCC_WP_Admin
{
    public static function init()
    {
        add_action('admin_menu', array(__CLASS__, 'menu'));
        add_action('admin_init', array(__CLASS__, 'keep_current'));
        add_action('admin_post_mmcc_save', array(__CLASS__, 'save'));
        add_action('admin_post_mmcc_check_updates', array(__CLASS__, 'check_updates'));
        add_filter('plugin_action_links_' . MMCC_WP::basename(), array(__CLASS__, 'links'));
    }

    public static function menu()
    {
        add_options_page('MedManager Cloud', 'MedManager Cloud', 'manage_options', 'medmanager-cloud', array(__CLASS__, 'page'));
    }

    public static function links($links)
    {
        array_unshift($links, '<a href="' . esc_url(admin_url('options-general.php?page=medmanager-cloud')) . '">Settings</a>');
        return $links;
    }

    /** On admin pages: keep the config in step with wp-config.php and the folder files in step with the plugin. */
    public static function keep_current()
    {
        if (!current_user_can('manage_options') || !MMCC_WP::server_ok() || MMCC_WP::config_path() === '') {
            return;
        }
        MMCC_WP::ensure_config();
        $r = MMCC_WP::ensure_folder();
        is_wp_error($r) ? update_option('mmcc_folder_error', $r->get_error_message(), false) : delete_option('mmcc_folder_error');
    }

    private static function back($msg, $type = 'success')
    {
        set_transient('mmcc_notice_' . get_current_user_id(), array($msg, $type), 60);
        wp_safe_redirect(admin_url('options-general.php?page=medmanager-cloud'));
        exit;
    }

    public static function check_updates()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Not allowed.');
        }
        check_admin_referer('mmcc_check_updates');
        $latest = MMCC_WP::check_latest(true);
        delete_site_transient('update_plugins');
        wp_update_plugins();
        $state = get_option('mmcc_latest', array());
        self::back($latest ? 'Checked: the newest signed release is ' . $latest['version'] . '.' : 'Update check failed: ' . ($state['error'] ?? 'unknown'), $latest ? 'success' : 'error');
    }

    public static function save()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Not allowed.');
        }
        check_admin_referer('mmcc_save');
        $in = wp_unslash($_POST);
        $msgs = array();

        $level = isset($in['level']) && in_array($in['level'], MMCC_WP::LEVELS, true) ? $in['level'] : 'minor';
        update_option('mmcc_auto_update_level', $level);
        update_option('mmcc_delete_data', empty($in['delete_data']) ? 0 : 1);

        // database
        $mode = isset($in['db_mode']) && $in['db_mode'] === 'separate' ? 'separate' : 'wordpress';
        $c = MMCC_WP::config() ?: array();
        if ($mode === 'separate') {
            $host = trim((string) ($in['db_host'] ?? 'localhost'));
            $name = trim((string) ($in['db_name'] ?? ''));
            $user = trim((string) ($in['db_user'] ?? ''));
            $pass = (string) ($in['db_pass'] ?? '');
            $prefix = trim((string) ($in['db_prefix'] ?? ''));
            if ($pass === '' && get_option('mmcc_db_mode') === 'separate') {
                $pass = (string) ($c['pass'] ?? ''); // empty field: keep the stored password
            }
            if (!preg_match('/^[A-Za-z0-9_.:\[\]\/-]{1,255}$/', $host) || !preg_match('/^[A-Za-z0-9_$-]{1,64}$/', $name) || $user === ''
                || ($prefix !== '' && !preg_match('/^[A-Za-z0-9_]{1,32}$/', $prefix))) {
                self::back('Database: check the host, name, user and table prefix (letters, digits and _, at most 32).', 'error');
            }
            $dsn = 'mysql:' . (strpos($host, '/') === 0 ? 'unix_socket=' . $host
                : 'host=' . preg_replace('/:\d+$/', '', $host) . (preg_match('/:(\d+)$/', $host, $m) ? ';port=' . $m[1] : ''))
                . ";dbname=$name;charset=utf8mb4";
            try {
                new PDO($dsn, $user, $pass, array(PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_TIMEOUT => 10));
            } catch (PDOException $e) {
                self::back('Database: could not connect: ' . $e->getMessage(), 'error');
            }
            $c = array_merge($c, array('dsn' => $dsn, 'user' => $user, 'pass' => $pass));
            if ($prefix === '') {
                unset($c['table_prefix']);
            } else {
                $c['table_prefix'] = $prefix;
            }
            $msgs[] = 'Database settings saved. The tables are created on the first sync request.';
        }
        update_option('mmcc_db_mode', $mode);
        if ($c) {
            $r = MMCC_WP::write_config($c);
            if (is_wp_error($r)) {
                self::back($r->get_error_message(), 'error');
            }
        }

        // folder
        $folder = trim((string) ($in['folder'] ?? MMCC_WP::folder()), " /");
        if (!preg_match('/^[A-Za-z0-9_-]{1,40}$/', $folder) || in_array(strtolower($folder), array('wp-admin', 'wp-content', 'wp-includes'), true)) {
            self::back('Folder name: letters, digits, - and _ only (and not a WordPress folder).', 'error');
        }
        $old = MMCC_WP::folder();
        if ($folder !== $old) {
            if (file_exists(MMCC_WP::folder_path($folder))) {
                self::back(sprintf('%s exists already; choose another name.', MMCC_WP::folder_path($folder)), 'error');
            }
            update_option('mmcc_folder', $folder);
            $r = MMCC_WP::ensure_folder();
            if (is_wp_error($r)) {
                update_option('mmcc_folder', $old);
                self::back($r->get_error_message(), 'error');
            }
            MMCC_WP::remove_folder($old);
            $msgs[] = 'The server address changed: enter the new one in MedManager on every device.';
        }
        $r = MMCC_WP::ensure_config();
        if (is_wp_error($r)) {
            self::back($r->get_error_message(), 'error');
        }
        self::back($msgs ? implode(' ', $msgs) : 'Saved.');
    }

    /** wp-cron.php as Plesk's "Run a PHP script" wants it: relative to the subscription's home (httpdocs/wp-cron.php). */
    public static function plesk_script_path()
    {
        $path = str_replace('\\', '/', ABSPATH) . 'wp-cron.php';
        if (preg_match('#/vhosts/[^/]+/(.+)$#', $path, $m)) {
            return $m[1];
        }
        return 'httpdocs/wp-cron.php';
    }

    private static function status()
    {
        $url = MMCC_WP::server_url() . '/v1/server';
        $res = wp_remote_get($url, array('timeout' => 15, 'headers' => array('Accept' => 'application/json')));
        if (is_wp_error($res)) {
            return array(false, 'No answer from ' . $url . ': ' . $res->get_error_message());
        }
        $code = wp_remote_retrieve_response_code($res);
        $body = wp_remote_retrieve_body($res);
        $j = json_decode($body, true);
        if ($code === 200 && is_array($j) && isset($j['version'])) {
            return array(true, sprintf('The server answers (release %s, moving groups %s).', $j['release'] ?? '?', !empty($j['move']) ? 'possible' : 'not set up'));
        }
        if ($code === 403) {
            return array(false, "$url answered HTTP 403 Forbidden. Either the web server can't read the server folder (it should be 755, with index.php and .htaccess 644; the plugin sets this on every admin page load, so check the folder's owner if it stays), or the host's bot protection blocks it (exclude the folder there).");
        }
        if (stripos($body, '<html') !== false || stripos(wp_remote_retrieve_header($res, 'content-type'), 'text/html') !== false) {
            return array(false, "WordPress (or the host) answered $url with a web page, not the server. The folder's .htaccess is not in effect: on nginx or managed WordPress hosting the host needs a rule for this folder (see below).");
        }
        return array(false, sprintf('%s answered HTTP %d: %s', $url, $code, substr(wp_strip_all_tags($body), 0, 200)));
    }

    public static function page()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $notice = get_transient('mmcc_notice_' . get_current_user_id());
        delete_transient('mmcc_notice_' . get_current_user_id());
        $c = MMCC_WP::config() ?: array();
        $mode = get_option('mmcc_db_mode', 'wordpress');
        $latest = get_option('mmcc_latest', array());
        $show_key = isset($_GET['show_key']) && wp_verify_nonce((string) ($_GET['_wpnonce'] ?? ''), 'mmcc_show_key');
        echo '<div class="wrap"><h1>MedManager Cloud</h1>';
        if ($notice) {
            echo '<div class="notice notice-' . esc_attr($notice[1]) . '"><p>' . esc_html($notice[0]) . '</p></div>';
        }
        if (!MMCC_WP::server_ok()) {
            echo '<div class="notice notice-error"><p>The server files (server/) are missing from the plugin. Install it from the release zip.</p></div></div>';
            return;
        }
        if ($err = get_option('mmcc_folder_error')) {
            echo '<div class="notice notice-error"><p>' . esc_html($err) . '</p></div>';
        }
        if ($err = get_option('mmcc_update_error')) {
            echo '<div class="notice notice-error"><p>' . esc_html($err) . '</p></div>';
        }
        list($ok, $msg) = self::status();

        echo '<h2>Status</h2><table class="form-table"><tr><th>Server address</th><td><code style="font-size:1.2em">' . esc_html(MMCC_WP::server_url()) . '</code>'
            . '<p class="description">Enter this address in MedManager, Cloud Connect, on each device.</p></td></tr>'
            . '<tr><th>Check</th><td>' . ($ok ? '&#10003; ' : '&#10007; ') . esc_html($msg) . '</td></tr>';
        $lc = get_option('mmcc_last_cleanup');
        echo '<tr><th>Hourly cleanup</th><td>' . ($lc ? esc_html(sprintf('last run %s ago', human_time_diff($lc['at']))) : 'not run yet')
            . (wp_next_scheduled('mmcc_cleanup') ? '' : ' &mdash; <b>not scheduled</b> (deactivate and activate the plugin)') . '</td></tr></table>';

        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="mmcc_save">';
        wp_nonce_field('mmcc_save');

        echo '<h2>Folder</h2><table class="form-table"><tr><th><label for="mmcc-folder">Folder name</label></th><td>'
            . '<code>' . esc_html(home_url('/')) . '</code><input type="text" id="mmcc-folder" name="folder" value="' . esc_attr(MMCC_WP::folder()) . '" class="regular-text" style="width:12em">'
            . '<p class="description">A real folder in the site root (' . esc_html(MMCC_WP::site_root()) . ') with its own index.php and .htaccess, so WordPress doesn\'t load for sync requests. Changing it changes the server address.</p></td></tr></table>';

        echo '<h2>Database</h2><table class="form-table"><tr><th>Where</th><td>'
            . '<label><input type="radio" name="db_mode" value="wordpress"' . checked($mode, 'wordpress', false) . '> WordPress\'s own database, tables named <code>' . esc_html(MMCC_WP::wordpress_db()['table_prefix']) . '*</code></label><br>'
            . '<label><input type="radio" name="db_mode" value="separate"' . checked($mode, 'separate', false) . '> A separate MySQL / MariaDB database:</label></td></tr>';
        $sep = $mode === 'separate';
        $host = $sep && preg_match('/host=([^;]+)(;port=(\d+))?/', (string) ($c['dsn'] ?? ''), $m) ? $m[1] . (isset($m[3]) ? ':' . $m[3] : '') : 'localhost';
        $name = $sep && preg_match('/dbname=([^;]+)/', (string) ($c['dsn'] ?? ''), $m) ? $m[1] : '';
        foreach (array(array('db_host', 'Host', $host, 'text'), array('db_name', 'Database', $name, 'text'), array('db_user', 'User', $sep ? ($c['user'] ?? '') : '', 'text'),
            array('db_pass', 'Password', '', 'password'), array('db_prefix', 'Table prefix (optional)', $sep ? ($c['table_prefix'] ?? '') : '', 'text')) as $f) {
            echo '<tr><th><label for="' . $f[0] . '">' . esc_html($f[1]) . '</label></th><td><input type="' . $f[3] . '" id="' . $f[0] . '" name="' . $f[0] . '" value="' . esc_attr($f[2]) . '" class="regular-text" autocomplete="off">'
                . ($f[0] === 'db_pass' && $sep ? '<p class="description">Leave empty to keep the stored password.</p>' : '') . '</td></tr>';
        }
        echo '</table>';

        echo '<h2>Updates</h2><table class="form-table"><tr><th>Installed</th><td>' . esc_html(MMCC_WP::version()) . '</td></tr><tr><th>Newest signed release</th><td>'
            . (!empty($latest['latest']['version']) ? esc_html($latest['latest']['version']) : '&mdash;')
            . (!empty($latest['error']) ? ' <span style="color:#b32d2e">' . esc_html('Last check failed: ' . $latest['error']) . '</span>' : '')
            . (!empty($latest['at']) ? ' <span class="description">(checked ' . esc_html(human_time_diff($latest['at'])) . ' ago)</span>' : '') . '</td></tr>'
            . '<tr><th><label for="mmcc-level">Automatic updates</label></th><td><select id="mmcc-level" name="level">'
            . '<option value="minor"' . selected(MMCC_WP::level() === 'patch' ? 'patch' : 'minor', 'minor', false) . '>Every new release (recommended)</option>'
            . '<option value="patch"' . selected(MMCC_WP::level(), 'patch', false) . '>Only later builds of the installed day\'s release</option></select>'
            . '<p class="description">Updates appear in Dashboard &gt; Updates like any plugin\'s; each is checked against MedManager\'s release signature first. '
            . 'Automatic updates also need "Enable auto-updates" for this plugin in the Plugins list, and then install only the versions chosen here. '
            . 'Releases are numbered by date, like the MedManager app: 2026.1220.2 is the second release made on 20 December 2026.</p></td></tr></table>';

        echo '<h2>Uninstall</h2><table class="form-table"><tr><th>Data</th><td><label><input type="checkbox" name="delete_data" value="1"' . checked((int) get_option('mmcc_delete_data', 0), 1, false)
            . '> When the plugin is deleted, also delete the server\'s tables and its config file (keys)</label>'
            . '<p class="description">Without this, deleting the plugin removes the folder but keeps the tables and the config, so installing it again carries on with the same devices.</p></td></tr></table>';
        submit_button('Save');
        echo '</form>';

        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '"><input type="hidden" name="action" value="mmcc_check_updates">';
        wp_nonce_field('mmcc_check_updates');
        submit_button('Check for updates now', 'secondary', 'submit', false);
        echo '</form>';

        $outside = (int) get_option('mmcc_config_outside', 0) === 1;
        echo '<h2>Keys</h2><p>Config file: <code>' . esc_html(MMCC_WP::config_path()) . '</code> ' . ($outside ? '(outside the web root).'
            : '<br><b>Inside the web root</b>, because the folder above the site isn\'t writable: it is protected by a deny-all .htaccess, and as a PHP file that only returns settings it prints nothing if requested. On nginx, also deny <code>/wp-content/uploads/medmanager-cloud-private/</code> in the server config.') . '</p>';
        if ($show_key) {
            echo '<p>Server key (keep a copy in a password manager; without it stored recovery backups can\'t be opened):<br><code style="font-size:1.1em">' . esc_html($c['server_key'] ?? '') . '</code></p>';
        } else {
            echo '<p><a class="button" href="' . esc_url(wp_nonce_url(admin_url('options-general.php?page=medmanager-cloud&show_key=1'), 'mmcc_show_key')) . '">Show the server key</a> '
                . '<span class="description">Keep a copy somewhere safe.</span></p>';
        }

        $cron = esc_html(site_url('/wp-cron.php?doing_wp_cron'));
        $plesk = esc_html(self::plesk_script_path());
        echo '<h2>Timers</h2><p>The hourly cleanup and the update check run from WP-Cron, which only runs when someone visits the site. On a quiet site they run late. '
            . 'A real cron job every 15 minutes fixes that.</p>'
            . '<p><b>cPanel</b> (Advanced &gt; Cron Jobs):</p><p><code>*/15 * * * * wget -q -O /dev/null "' . $cron . '"</code></p>'
            . '<p><b>Plesk</b> (Websites &amp; Domains &gt; Dev Tools &gt; Scheduled Tasks &gt; Add Task):</p><ol style="margin-left:2em">'
            . '<li>Tick <b>Active</b>, and choose the task type <b>Run a PHP script</b>. If <b>Fetch a URL</b> or a wget command fails on your host, this one still works, because it doesn\'t go through the website.</li>'
            . '<li><b>Script path</b>: <code>' . $plesk . '</code>, with no arguments.</li>'
            . '<li><b>Use PHP version</b>: the same version as the site, ' . esc_html(PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION) . ' (shown under PHP on the domain\'s dashboard). Another version can make WordPress stop with an error.</li>'
            . '<li><b>Run</b>: <b>Cron style</b>, <code>*/15 * * * *</code>. <b>Description</b>: for example WP-Cron. <b>Notify</b>: <b>Errors only</b> tells you if it stops working.</li>'
            . '<li>Press <b>Run Now</b> to test it, then <b>OK</b>.</li></ol>'
            . '<p>Then, optionally, <code>define(\'DISABLE_WP_CRON\', true);</code> in wp-config.php.</p>';

        echo '<h2>nginx, managed WordPress hosting, caching</h2><ul style="list-style:disc;margin-left:2em">'
            . '<li>The folder\'s <code>.htaccess</code> works on Apache and LiteSpeed. On <b>nginx</b> (and many managed WordPress hosts) .htaccess is ignored and WordPress answers instead; the host must add a rule like '
            . '<code>location ~ ^/' . esc_html(MMCC_WP::folder()) . '/v1/ { rewrite ^ /' . esc_html(MMCC_WP::folder()) . '/index.php last; }</code> before the PHP location, '
            . 'or run the server on a subdomain with the PHP release (README).</li>'
            . '<li>Exclude <code>/' . esc_html(MMCC_WP::folder()) . '/*</code> from page caches (LiteSpeed Cache, Varnish, a CDN). The server sends <code>Cache-Control: no-store</code>, but some caches ignore it.</li>'
            . '<li>Bot protection ("verify you are human" pages) must not apply to this folder: the app can\'t pass it.</li></ul>';
        echo '</div>';
    }
}

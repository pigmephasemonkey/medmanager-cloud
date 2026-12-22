=== MedManager Cloud ===
Requires at least: 5.9
Requires PHP: 8.1
Stable tag: @@VERSION@@

Runs a MedManager Cloud Connect sync server on your WordPress site.

== Description ==

MedManager's Cloud Connect keeps a household's devices in sync through a small server that only relays
end-to-end encrypted packets: it never sees medication data. This plugin runs that server on your WordPress site.

* The server lives in its own folder, `/mmcloud/` by default (Settings > MedManager Cloud to rename it), with its own
  `index.php` and `.htaccess`. Apache and LiteSpeed apply the deepest folder's rewrite rules and don't inherit
  WordPress's, so WordPress does not load for sync requests.
* Database: WordPress's own database with tables named `<wp prefix>mmcc_*` (default), or a separate database.
* Keys: made on activation and kept in a config file outside the web root when the folder above the site is
  writable; otherwise in `wp-content/uploads/medmanager-cloud-private/` behind a deny-all `.htaccess`.
* Updates: from the signed releases on GitHub (https://github.com/pigmephasemonkey/medmanager-cloud/releases).
  `latest.json` is checked against MedManager's release key before WordPress is told about an update, and again
  before the zip (checked by its SHA-256) is installed.
* Timers: WP-Cron runs the hourly cleanup and the update check. Quiet sites run WP-Cron late, so a real cron job that
  calls wp-cron.php every 15 minutes is recommended. The settings page shows the steps for cPanel and for Plesk
  (Scheduled Tasks, Run a PHP script, the site's own PHP version).
* Permissions: the plugin sets its folder to 755 and its files to 644, so hosts such as Plesk don't answer 403.

The address to enter in MedManager is shown under Settings > MedManager Cloud, e.g. `https://example.com/mmcloud`.

== Installation ==

1. Download `medmanager-cloud-wordpress-<version>.zip` from the latest release on GitHub.
2. Plugins > Add New > Upload Plugin, choose the zip, Install, Activate.
3. Settings > MedManager Cloud: check that the status says the server answers, and copy the server address.
4. Keep a copy of the server key (Show the server key).

== Limits ==

* nginx and many managed WordPress hosts ignore `.htaccess`: WordPress then answers `/mmcloud/v1/...` itself and sync
  fails. The host needs a rule such as
  `location ~ ^/mmcloud/v1/ { rewrite ^ /mmcloud/index.php last; }` (before the PHP location), or run the server on a
  subdomain with the PHP release instead.
* Exclude `/mmcloud/*` from page caches and CDNs, and from bot protection ("verify you are human" pages).
* Single sites only: not network-activated on multisite.
* Deactivating removes the folder (sync stops); activating writes it again. Deleting the plugin keeps the tables and
  the config unless "delete data" is ticked.

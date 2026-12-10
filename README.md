# medmanager-cloud

Cloud Connect server for MedManager: a blind relay that holds end-to-end encrypted sync packets
between a user's paired devices. PHP 8 + MariaDB, deployed on shared cPanel hosting.

- Protocol (shared with the app and the KOReader plugin): [PROTOCOL.md](PROTOCOL.md)

## Layout

- `src/App.php`: the whole API (§7 of the protocol), `src/bootstrap.php`: config, DB, HTTP glue.
- `public/index.php` + `public/.htaccess`: front controller (everything under `/v1/`).
- `migrations/*.sql`: applied automatically on the first request after a deploy (`schema_migrations`).
- `bin/cron.php`: hourly cleanup (expired tokens, pairings, packets past 60 days → resync flag).
- `tests/run.php`: API tests against a real MariaDB database.

## Config

A PHP file **outside the web root**, by default `~/medmanager-cloud-config.php` (or env `MMCC_CONFIG`):

```php
<?php return [
  'dsn' => 'mysql:host=localhost;dbname=<db>;charset=utf8mb4',
  'user' => '<db user>', 'pass' => '<db password>',
  'server_key' => '<32 random bytes, base64url>',   // at-rest key for recovery backups
  'cron_key' => '<random string>',                  // for POST /v1/cron (X-Cron-Key header)
];
```

## Deploy (cPanel)

1. cPanel Git Version Control clones this repo to `~/repos/medmanager-cloud`; "Update from Remote"
   pulls new commits (no build step).
2. The domain's docroot holds a two-line `index.php` that requires
   `~/repos/medmanager-cloud/public/index.php`, plus a copy of `public/.htaccess`.
3. Cron: `php ~/repos/medmanager-cloud/bin/cron.php` hourly.

## Test

```sh
mysql -uroot -e "CREATE DATABASE mmcc_test; CREATE USER 'mmcc'@'localhost' IDENTIFIED BY 'testpw'; GRANT ALL ON mmcc_test.* TO 'mmcc'@'localhost'"
php tests/run.php        # env MMCC_TEST_DSN / MMCC_TEST_USER / MMCC_TEST_PASS to override
```

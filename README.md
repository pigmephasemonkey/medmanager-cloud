# medmanager-cloud

Cloud Connect server for MedManager: a blind relay that holds end-to-end encrypted sync packets
between a user's paired devices. The server never sees medication data, only encrypted packets.

- Protocol (shared with the app and the KOReader plugin): [PROTOCOL.md](PROTOCOL.md)

Anyone can run their own server. There are two versions with the same HTTP API, and the same
test suite checks both:

| Version | Runs on | Storage | Folder |
| --- | --- | --- | --- |
| PHP | Any web host with PHP 8.1+ and MariaDB or MySQL (shared cPanel hosting, a VPS, a container) | MariaDB | `src/`, `public/`, `migrations/`, `bin/` |
| TypeScript | Cloudflare Workers (the free plan works for a household, see below) | D1 (SQLite) for records, R2 for packets over 128 KiB | `workers/` |

Pick one. Devices paired on one server don't carry over to another: to move, point the app at
the new server and pair the devices again.

## Install

Four ways, from least to most hands-on. Each ends with a server address (for example
`https://medmanager-cloud.you.workers.dev` or `https://example.com/mmcloud`) to enter in MedManager's Cloud Connect.

| Route | For | Updates |
| --- | --- | --- |
| [1. Cloudflare Workers](#1-cloudflare-workers) | No server of your own; the free plan fits a household | Redeploy, or automatic with Workers Builds |
| [2. cPanel installer](#2-cpanel-installer) | Shared cPanel hosting | Automatic, signed releases (cron) |
| [3. WordPress plugin](#3-wordpress-plugin) | A WordPress site on Apache or LiteSpeed | WordPress's updater, signed releases |
| [4. Manual or Git](#4-manual-or-git) | Any PHP host, a VPS, a container; the original cPanel Git deploy | `git pull` (or a new release zip) |

### 1. Cloudflare Workers

**Deploy button:** [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/pigmephasemonkey/medmanager-cloud/tree/main/workers)

1. Once per Cloudflare account, turn on R2: in the dashboard open **R2** and add the R2 subscription (its free tier
   applies, see [Cloudflare free plan](#cloudflare-free-plan)). Without it the bucket can't be created.
2. Select the button. Cloudflare makes a copy in a new repository in your GitHub (or GitLab) account, creates
   the D1 database and R2 bucket named in `workers/wrangler.jsonc`, connects Workers Builds and deploys.
3. The setup page asks for two secrets. Make each value with
   `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='` (or
   `node -e 'console.log(require("crypto").randomBytes(32).toString("base64url"))'`):
   - `SERVER_KEY`: encrypts stored recovery backups. **Keep a copy** (a password manager): without it they can't be opened.
   - `CRON_KEY`: for the operator endpoints `POST /v1/cron` and `/v1/admin/purge`.
4. Optional, to let groups move to or from this server (PROTOCOL.md §11): in the Worker's **Settings > Variables and
   Secrets** add the secret `MOVE_KEY` (make it with the `node` command in [Deploy the Workers version](#deploy-the-workers-version))
   and the secret `PUBLIC_URL` (the Worker's own address, no trailing `/`). As secrets, both survive later deploys.
5. Check it: `node tests/api/smoke.mjs <the Worker's address>`.

**Script:** from a copy of this repository, with Node.js 22.19 or later:

```sh
cd workers
sh deploy.sh            # macOS, Linux
deploy.cmd              # Windows
```

It runs `npm install`, `wrangler login` (if needed) and `wrangler deploy`; on the first install it makes `SERVER_KEY`,
`CRON_KEY` and `MOVE_KEY` and pipes each straight into `wrangler secret put` without printing it, and saves one copy
of `SERVER_KEY` to a file you choose (keep it safe, then delete it). It sets `PUBLIC_URL` from the address `wrangler
deploy` prints (as a secret, so later plain deploys keep it), and finishes with `tests/api/smoke.mjs`. Running it again
redeploys and keeps every secret. With your own domain: `sh deploy.sh --public-url https://sync.example.com`. Turn on
R2 first (step 1 above).

**Deploy from GitHub (Workers Builds):** fork this repository, then in the dashboard **Workers & Pages > Create
application > Import a repository** (or, for an existing Worker, **Settings > Builds > Connect**), pick your fork,
set **Root directory** to `workers`, keep the deploy command `npx wrangler deploy`. Each push to your fork's `main`
deploys. The Worker's name in the dashboard must match `name` in `wrangler.jsonc` (`medmanager-cloud`). Set the secrets
once in **Settings > Variables and Secrets** (or with `deploy.sh`); Builds never touches them.

The tool stays wrangler (pinned in `workers/package.json`). Cloudflare's newer `cf` CLI can also deploy and manage
Wrangler projects, but nothing here needs it. The step-by-step wrangler commands are in
[Deploy the Workers version](#deploy-the-workers-version).

### 2. cPanel installer

1. Download [`mminstall.cpanel.php`](https://github.com/pigmephasemonkey/medmanager-cloud/releases/latest/download/mminstall.cpanel.php)
   from the latest release and upload it (cPanel **File Manager**) to the folder of the site or subdomain that should
   run the server, e.g. `public_html` or a subdomain's folder.
2. In cPanel, **Security > Manage API Tokens > Create**: a name (e.g. `mminstall`) and an expiry date. Copy the token.
3. Open `https://<your site>/mminstall.cpanel.php`, enter your cPanel user name and the token. Nothing happens before
   cPanel accepts the token, and it is used for that run only (never written to disk; between the installer's pages it
   travels encrypted, with the key in a cookie). Installing into the folder the installer is in keeps the installer
   reachable until it has finished and deleted itself.
4. The installer checks PHP (8.1 or later; it can switch the site's version through MultiPHP) and the extensions
   (`pdo_mysql`, `openssl`, `json`, `zip` or `phar`, `curl` or `allow_url_fopen`), and says how to turn on missing ones
   (CloudLinux **Select PHP Version**, or ask the host). Choose **Install**. It:
   - creates a database and a user with a 40-character random password through cPanel's API (with your account's
     name prefix and length limits),
   - downloads the latest release from GitHub and checks it (signature of `latest.json`, SHA-256 of the zip),
   - installs it into `~/medmanager-cloud/releases/<version>/` and writes the site folder's `index.php` and
     `.htaccess` (only `/v1/` is answered). If the folder already holds a website, it uses a subfolder
     (`mmcloud` by default) and leaves the rest alone,
   - writes the config `~/medmanager-cloud-config.php` (mode 0600) with new `server_key`, `cron_key`, `move_key` and
     `public_url`, and shows `server_key` once: **keep a copy**,
   - adds two cron jobs at random minutes: the hourly cleanup and the update check every 6 hours,
   - checks `GET /v1/server`, shows the address for MedManager, and deletes itself.
5. Revoke the API token (same cPanel page).

Running the installer again repairs an install and keeps the config, keys and database. It uses cPanel's UAPI
(`Mysql`, `LangPHP`, `DomainInfo`) and, for cron, API 2 (`Cron::add_line`), over `https://<server>:2083`; if a cron
job can't be added, it prints the line to add under **Advanced > Cron Jobs**.

### 3. WordPress plugin

1. Download `medmanager-cloud-wordpress-<version>.zip` from the
   [latest release](https://github.com/pigmephasemonkey/medmanager-cloud/releases/latest).
2. **Plugins > Add New > Upload Plugin**, choose the zip, **Install**, **Activate**.
3. **Settings > MedManager Cloud** shows the server address (`https://<site>/mmcloud`), whether it answers, and the
   server key (keep a copy).

On activation the plugin makes a real folder `/mmcloud/` (renameable) in the site root with its own `index.php`, which
runs the plugin's bundled server code, and `.htaccess` (`RewriteBase /mmcloud/`, `index.php` and `v1/` only, everything
else 404, Authorization header passed on). Apache and LiteSpeed use the deepest folder's rewrite rules and don't
inherit WordPress's, so WordPress never loads for `/mmcloud/v1/*`. An existing folder of that name is taken only
when it is empty (or already the plugin's). Deactivating removes the folder; deleting the plugin keeps the tables and
the config unless **delete data** is ticked, and then drops only tables that are this server's (by name and by a
column only its table of that name has). The address's scheme is kept once chosen (https when the site's home is
https or the settings page was opened over https; once https, it stays https).

- **Database:** WordPress's own database with tables named `<wp prefix>mmcc_*` (config `table_prefix`, at most 32
  characters; a WordPress prefix that can't be used gives `mmcc<8 hex>_`, never a shared `mmcc_`; a config's prefix,
  once set, stays), or separate credentials.
- **Keys:** in a config file outside the web root when the folder above the site is writable; otherwise in
  `wp-content/uploads/medmanager-cloud-private/` behind a deny-all `.htaccess` (the file only returns an array, so a
  direct request prints nothing; on nginx deny that folder too). The settings page says which.
- **Timers:** WP-Cron runs the hourly cleanup and the update check. Quiet sites run WP-Cron late, so add a real cron
  job every 15 minutes. The settings page shows these steps with the site's own path and PHP version.
  - cPanel (**Advanced > Cron Jobs**): `*/15 * * * * wget -q -O /dev/null "https://<site>/wp-cron.php?doing_wp_cron"`.
  - Plesk (**Websites & Domains > Dev Tools > Scheduled Tasks > Add Task**): tick **Active**; task type **Run a PHP
    script** (it doesn't go through the website, so it works where **Fetch a URL** or wget fail); **Script path**
    `httpdocs/wp-cron.php` (relative to the subscription's home folder), no arguments; **Use PHP version** the same as
    the site's (shown under **PHP** on the domain's dashboard; another version can make WordPress stop with an error);
    **Run** **Cron style** `*/15 * * * *`; **Notify** **Errors only**; **Run Now** to test, then **OK**.
- **Folder permissions:** the plugin sets the folder to 755 and its `index.php` and `.htaccess` to 644 on activation,
  updates and admin page loads. Hosts such as Plesk otherwise give PHP-made folders 750, which the web server can't
  enter, so every request to `/mmcloud/` gets 403 Forbidden.
- **Updates:** the plugin reads the same signed `latest.json`, offers the WordPress zip through WordPress's updater,
  and checks the signature and the zip's SHA-256 again before WordPress installs it. After an update it calls
  `GET <address>/v1/server`; when that fails, the settings page says so until a later check passes.
- **nginx and managed WordPress hosting** ignore `.htaccess`, so WordPress answers `/mmcloud/v1/` and sync fails. The
  host needs a rule such as `location ~ ^/mmcloud/v1/ { rewrite ^ /mmcloud/index.php last; }` before the PHP
  location, or use a subdomain with route 2 or 4 instead.
- **Caching:** exclude `/mmcloud/*` from page caches and CDNs (the server sends `Cache-Control: no-store`, but not
  every cache obeys), and from bot protection.

### 4. Manual or Git

As before: [Deploy the PHP version](#deploy-the-php-version) (Git Version Control on cPanel, or any host) or
[Deploy the Workers version](#deploy-the-workers-version). The PHP release zip
(`medmanager-cloud-php-<version>.zip`) holds only the PHP server: `src/`, `public/`, `bin/`, `migrations/`,
`VERSION`, `README.md` and `PROTOCOL.md`, in a folder `medmanager-cloud-<version>/`.

## Updates

- **cPanel installer installs** run `php ~/medmanager-cloud/update.php` from cron every 6 hours (`bin/update.php` of
  the current release). It picks the newest server release by its version from the repository's release feed
  (`https://github.com/pigmephasemonkey/medmanager-cloud/releases.atom`, tags `v<version>` only, so the `server-list`
  release and GitHub's "Latest" mark don't matter), and downloads its `latest.json` and `latest.json.sig` from the
  release download URLs (`.../releases/download/v<version>/...`; when the feed can't be read,
  `.../releases/latest/download/...` as before). It never calls the GitHub API, whose unauthenticated limit of 60 calls
  an hour is shared by every site on a shared host's IP. It checks the RSA-SHA256
  signature against MedManager's release key built into the code, and refuses anything that doesn't verify. A newer
  version is installed only if the config allows it:

  ```php
  'auto_update' => true,           // false: only report (once per version) that an update exists
  'auto_update_level' => 'minor',  // 'minor' or 'major': every newer release; 'patch': only later builds of the
                                   // installed day's release (2026.1220.1 -> 2026.1220.2)
  ```

  Releases are numbered by date like the MedManager app (see [Releases](#releases)), so the number says when a
  release was made, not how big the change is; 'minor' and 'major' therefore mean the same. The first date release
  (2026.1220.1) counts as newer than 1.0.0 for both, so installs on the default level move to date numbers by
  themselves.

  It downloads the zip, checks its SHA-256 against the signed `latest.json`, unpacks it into
  `~/medmanager-cloud/releases/<version>/`, syntax-checks every PHP file, switches `~/medmanager-cloud/current` (a
  one-line pointer file, replaced with an atomic rename; no symlinks), and calls `GET /v1/server` on `public_url`. If
  that fails, it switches back. It keeps the current release and the two before it. It prints nothing when there is
  nothing to do, and one line when it updated or failed (cron mails output). A lock file stops overlapping runs.
  `php ~/medmanager-cloud/update.php --force` installs a newer release that the level holds back.
- **WordPress:** Dashboard > Updates, like any plugin (see route 3); automatic plugin updates install only versions within
  the level chosen in the settings.
- **Workers:** the hourly Cron Trigger updates the Worker itself once it has a deploy token (`workers/src/update.ts`).
  It picks the newest server release from the same release feed, checks `latest.json` against the release key built
  into the code (the same key as PHP), downloads the release's Worker bundle (`medmanager-cloud-worker-<version>.json`)
  and checks its SHA-256 against the signed `latest.json`, uploads it as a new version of the Worker with the running
  version's bindings and secrets, and deploys it. It then calls `GET /v1/server` on `PUBLIC_URL` until the new release
  answers (up to 3 minutes); if it doesn't, it deploys the previous version again and skips that release for a day.
  It only deploys when the active deployment is one version at 100%, and only a version that kept every binding.
  Results show in the Worker's logs as `mmcc update ...`; state is the R2 object `update/state.json`. Setup:

  1. Cloudflare dashboard > Manage Account > Account API Tokens > Create Token > Custom: scope **Specified Workers**,
     select this Worker, role **Editor**. (A token that can only edit this Worker.)
  2. `npx wrangler secret put CF_DEPLOY_TOKEN` (paste the token), and set the var `CF_ACCOUNT_ID` (the account id,
     Workers & Pages overview) and, if the Worker isn't named `medmanager-cloud`, `CF_SCRIPT_NAME`. `PUBLIC_URL` must be
     set (the check after the switch uses it).
  3. Optional vars: `AUTO_UPDATE` = `0` turns it off; `AUTO_UPDATE_LEVEL` = `patch` takes only later builds of the
     running release day (default `minor`: every newer release). Only date releases are taken.

  To switch back by hand: dashboard > the Worker > Deployments > deploy an earlier version. Without the token, run
  `deploy.sh` again from an updated copy, or let Workers Builds deploy each push to your fork (no signature check).
- **Git deploys:** `git pull` (cPanel: Git Version Control > Update from Remote). `update.php` refuses to run in a Git
  checkout.

**Database changes and switching back.** Switching back to the previous release can't undo a migration, so every
migration must leave the database readable by the previous release: only new tables, new columns that are `NULL` or
have a `DEFAULT`, and indexes. Dropping, renaming or changing a column waits until a release that no longer uses it
has been out for one version, and that migration file then carries a line `-- compat: <why>`.
`php tests/migrations.php` enforces this, and `tools/Publish-CloudRelease.ps1` runs it.
(`006_clear_pwp.sql` is such a file: it clears the removed move proof `pwp`, and the column stays.)

**Strict mode (December 2026).** Servers require the move proof `pwp2` and refuse orders that carry the old `pwp`
(`400 bad_field`, "pwp is no longer accepted"); migration 006 cleared every stored `pwp`, and `move/lookup` no longer
returns it. Apps from before `pwp2` can't move a group any more, and apps from the strict release on refuse a server
whose `GET /v1/server` lacks `"dh_sig":true` and `"move_pwp2":true`. So update the servers first, then the apps
(PROTOCOL.md §6, §11.2).

## Releases

A release has six assets: `medmanager-cloud-php-<version>.zip`, `medmanager-cloud-wordpress-<version>.zip`,
`mminstall.cpanel.php`, `medmanager-cloud-worker-<version>.json` (the Workers bundle, built by
`workers/build-bundle.mjs`: what `wrangler deploy --minify` would upload, reproducible from the locked dependencies),
`latest.json` (version, published date, `min_php`, commit, and per asset: name, size,
SHA-256) and `latest.json.sig` (base64 RSA-SHA256, PKCS#1 v1.5, over the exact bytes of `latest.json`). Only
`latest.json` is signed; it carries the other files' SHA-256. The key is MedManager's release key (RSA 4096, alias
`medmanager`, certificate SHA-256 `C30D1CFD14F27FA17F102F11B706BEED64C9F81A871630A18A9EB69E4FADD939`); its public key is
in `src/Release.php` and `mminstall.cpanel.php`. The private key stays on the build PC, so releases are made there,
not in GitHub Actions:

1. Set `VERSION` to the date release number, copy it to `workers/VERSION` (the copy the Workers server bundles, so
   that a copy of only `workers/`, as the Deploy to Cloudflare button makes, still builds; `node tests/version.mjs`
   checks the two match), commit and push to `main`. Server releases are numbered like the
   MedManager app: `yyyy.Mdd.N`, the release day (the build PC's local day) and N counting from 1 within that day,
   with no leading zeros: `2026.1220.1`, then `2026.1220.2`; `2027.105.1` for 5 January 2027. These are ordinary
   `X.Y.Z` numbers for every version comparison, above the one earlier release, `1.0.0`. The script refuses any
   other form, and any number not above every earlier release tag.
2. On the build PC (PowerShell 7):

   ```powershell
   $env:MEDMANAGER_KEYSTORE = 'C:\path\to\release-keystore.p12'
   $env:MEDMANAGER_KEYSTORE_PASS = '<keystore password>'
   $env:GITHUB_TOKEN = '<token with contents: write on this repository>'
   pwsh tools/Publish-CloudRelease.ps1 -Version 2026.1220.1
   ```

   It refuses a dirty tree, a `workers/VERSION` that differs from `VERSION`, a commit that isn't on `origin/main`, and
   a commit whose `tests` job in the GitHub workflow Tests (`.github/workflows/tests.yml`, every suite below, on each
   push to `main` and each pull request) hasn't passed (`-SkipCiCheck` skips that check when GitHub can't run it: run
   the tests yourself then). It runs the PHP checks if `php` is on PATH, builds both zips reproducibly from `git HEAD`
   (contents: `tools/release-manifest.json`), writes and signs `latest.json`, verifies the signature against the key in
   `src/Release.php`, creates the tag `v<version>` and a draft release, uploads the assets, publishes it as the latest
   release, and checks that `releases/latest/download/latest.json` serves it. `-NoUpload` builds and verifies only
   (files in `dist/<version>/`).

Updaters and the installer from December 2026 pick the newest server release by its version (the release feed), so a
`server-list` release marked **Latest** no longer stops them. Older installs, and the installer's own download link
(`releases/latest/download/mminstall.cpanel.php`), still follow the Latest mark until they have updated, so keep the
Latest release a server release: create the `server-list` release (see [Known servers](#known-servers)) as a
pre-release or with "Set as the latest release" unticked.

## Known servers

[`servers/servers.json`](servers/servers.json) lists the known servers, and
[`servers/servers.md`](servers/servers.md) is the same list for people. The apps load the JSON in
Cloud Connect (Load the list of servers) from the `server-list` release
(<https://github.com/pigmephasemonkey/medmanager-cloud/releases/download/server-list/servers.json>),
or from this repository's `main` branch if the release can't be reached. A typed address always works.

To add or change a server, edit `servers/servers.json`, run `node servers/build.mjs --write` (it checks
the list with the same rules the apps use and writes `servers.md`) and `node tests/servers.mjs`. On
`main`, the Server list workflow uploads both files to the `server-list` release.

An entry's `url` is the server's base address: its host (`https://medmanager.example.org`, a port is fine) or, for a
server in a website's folder (the cPanel installer in a subfolder, the WordPress plugin), the host and the folder
(`https://example.com/mmcloud`), with no trailing `/` and without `/v1`. MedManager 2026.1219.2 and older (and its
e-reader plugin) take only a host: they leave a folder entry out of their list and still load the rest, and their
users can still type its address. So keep at least one host entry, and keep the default a host.

## Layout

- `src/App.php`: the whole API (§7 of the protocol), `src/bootstrap.php`: config, DB, HTTP glue.
- `public/index.php` + `public/.htaccess`: front controller (everything under `/v1/`).
- `migrations/*.sql`: applied automatically on the first request after a deploy (`schema_migrations`).
- `bin/cron.php`: hourly cleanup (expired tokens, pairings, packets past 60 days → resync flag).
- `workers/src/`: the Workers version. `app.ts` is a function-by-function port of `App.php`,
  `schema.ts` holds its tables, `index.ts` is the HTTP and Cron Trigger glue.
- `workers/wrangler.jsonc`: Workers config (D1 database, R2 bucket, hourly Cron Trigger).
- `tests/run.php`: PHP unit-level API tests against a real MariaDB database.
- `servers/`: the list of known servers (see above), `tests/servers.mjs` checks it.
- `tests/api/`: the shared HTTP test suite (`suite.mjs`) with a runner for each version, and
  `smoke.mjs`, a read-only check of a deployed server. `held.mjs` and `move-held.mjs` test signed key-exchange keys
  (`dh_sig`) and the move proof `pwp2`, including the refusal of the removed `pwp` (PROTOCOL.md §6, §11.2), with the
  vectors in `testvectors/held-v2.json`; `suite.mjs` and `move.mjs` test the rest of the API and of moves.
- `VERSION`: the server release (`yyyy.Mdd.N`, see [Releases](#releases)). `GET /v1/server` reports it as `release`
  (PHP reads the file; the Worker bundles it as text through the `rules` entry in `workers/wrangler.jsonc`).
- `src/Release.php`: signed releases (download, signature and SHA-256 checks, unpack, switch, roll back);
  `bin/update.php`: the cron updater for installer installs; `src/Db.php`: the optional table prefix.
- `mminstall.cpanel.php`: the cPanel installer. `wordpress/medmanager-cloud/`: the WordPress plugin (the release zip
  adds the server code under `server/`). `workers/deploy.sh`, `deploy.cmd`, `deploy.mjs`: the Workers deploy script.
- `tools/Publish-CloudRelease.ps1`, `tools/release-manifest.json`: building, signing and publishing a release.
- `tests/release/`: tests for the updater, the installer (fake cPanel API) and the plugin (WordPress stubbed);
  `tests/migrations.php`: migrations stay readable by the previous release.

## Deploy the PHP version

Needs PHP 8.1 or later (`array_is_list` in `src/Move.php`) with the `pdo_mysql` and `openssl` extensions, and
MariaDB or MySQL (tested with PHP 8.3 and MariaDB 10.11). There is no build step.

1. Create a database and a user for it.
2. Write the config file **outside the web root**, by default `~/medmanager-cloud-config.php`
   (or set the env variable `MMCC_CONFIG` to its path):

   ```php
   <?php return [
     'dsn' => 'mysql:host=localhost;dbname=<db>;charset=utf8mb4',
     'user' => '<db user>', 'pass' => '<db password>',
     'server_key' => '<32 random bytes, base64url>',   // at-rest key for recovery backups
     'cron_key' => '<random string>',                  // for POST /v1/cron (X-Cron-Key header)
     // Optional, to let groups move to or from this server (PROTOCOL.md §11):
     'move_key' => '<P-256 private key, base64url PKCS#8 DER>',
     'public_url' => 'https://your-server.example',    // this server's own address, no trailing /
     // Optional: put a prefix in front of every table name, to share a database (e.g. 'mmcc_'; at most 32 characters):
     // 'table_prefix' => 'mmcc_',
     // Optional: server-wide limits (defaults 200 groups and 5 GB of stored packets). Past either, new groups (and
     // moves in) are answered 507 server_full; past the total, uploads too.
     // 'max_groups' => 200, 'max_total_bytes' => 5 * 1024 * 1024 * 1024,
     // Optional: the addresses (or CIDR ranges) of a reverse proxy or CDN in front of the site. Requests from them are
     // counted by CF-Connecting-IP / X-Forwarded-For; without this every client counts as the proxy's address.
     // 'trusted_proxies' => ['173.245.48.0/20', '2400:cb00::/32'],
     // Optional: also take the cron key as ?key= (a web cron service that can't send headers). It then lands in logs.
     // 'cron_key_in_query' => true,
   ];
   ```

   Make the two keys with
   `php -r 'echo rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "="), "\n";'`.
   Keep `server_key` safe: without it, stored recovery backups can't be opened.
   Make `move_key` with
   `php -r '$k = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]); openssl_pkey_export($k, $pem); echo rtrim(strtr(base64_encode(base64_decode(preg_replace("/-----[^-]+-----|\\s/", "", $pem))), "+/", "-_"), "="), "\n";'`
   (or the `node` command in the Workers steps). It signs move receipts only. Without `move_key` and
   `public_url` the server still works, but groups can't move to or from it.
3. Put the code on the server and point the site at `public/`:
   - **cPanel:** Git Version Control clones this repo to `~/repos/medmanager-cloud`, and "Update from
     Remote" pulls new commits. The domain's docroot holds a two-line `index.php` that requires
     `~/repos/medmanager-cloud/public/index.php`, plus a copy of `public/.htaccess`.
   - **Any other host:** make `public/` the document root. On Apache, `.htaccess` does the routing;
     on nginx, send every `/v1/` request to `public/index.php`.
   - `public/.htaccess` has a rule that sends Let's Encrypt challenges to `dev.stealthit.ca`. That
     rule is for the original host only: delete it on your own server.
4. Cron, hourly: `php /path/to/medmanager-cloud/bin/cron.php`.
5. Check it: `node tests/api/smoke.mjs https://your-server.example` (read-only).

Some shared hosts put a "verify you are human" page in front of every site. The app can't pass
that page, so sync fails; ask the host to exempt the server's address from its bot protection.

## Deploy the Workers version

Needs Node.js 22.19 or later (what wrangler 4.173 asks for) and a Cloudflare account. All commands run in `workers/`.

1. `npm install`
2. `npx wrangler login`
3. R2 has to be turned on for the account once: in the Cloudflare dashboard, open R2 and add the
   R2 subscription. Its free tier applies (see below).
4. `npx wrangler deploy`
   Wrangler 4.45 or later creates the D1 database and R2 bucket named in `wrangler.jsonc` on the
   first deploy and may write their ids back into that file. Keep that change in your own copy;
   don't send it to a public repository. With an older wrangler, create them first:
   `npx wrangler d1 create medmanager-cloud`, then `npx wrangler r2 bucket create medmanager-cloud-packets`,
   and copy the database id into `wrangler.jsonc`.
5. Set the two secrets (never put them in `wrangler.jsonc`):

   ```sh
   node -e 'console.log(require("crypto").randomBytes(32).toString("base64url"))'   # run twice: one value per key
   npx wrangler secret put SERVER_KEY     # paste the first value
   npx wrangler secret put CRON_KEY       # paste the second value
   ```

   Keep a copy of `SERVER_KEY` somewhere safe: without it, stored recovery backups can't be opened.
   Optional, to let groups move to or from this server (PROTOCOL.md §11): set the secret `MOVE_KEY`
   and the variable `PUBLIC_URL` (this Worker's own address, no trailing `/`):

   ```sh
   node -e 'const c=require("crypto");process.stdout.write(c.generateKeyPairSync("ec",{namedCurve:"P-256"}).privateKey.export({type:"pkcs8",format:"der"}).toString("base64url"))' | npx wrangler secret put MOVE_KEY
   npx wrangler deploy --var PUBLIC_URL:https://medmanager-cloud.<your-subdomain>.workers.dev
   ```

   (or add `"vars": {"PUBLIC_URL": "..."}` to your own copy of `wrangler.jsonc`). A plain `npx wrangler deploy`
   without `--var` drops a var set this way; `PUBLIC_URL` can instead be a secret
   (`npx wrangler secret put PUBLIC_URL`), which later deploys keep. `deploy.sh` does that.
6. Deploy prints the address, `https://medmanager-cloud.<your-subdomain>.workers.dev`. Check it with
   `node ../tests/api/smoke.mjs <that address>`. To use your own domain, add a Custom Domain to the
   Worker in the dashboard.

The tables are created on the first request. The hourly cleanup runs from the Cron Trigger in
`wrangler.jsonc`; no other cron job is needed. Its 03:xx UTC run also deletes R2 objects that no packet names any
more (left when an upload stopped half way).

Optional vars, as for PHP: `MAX_GROUPS` (default 200) and `MAX_TOTAL_BYTES` (default 5 GB): past either, new groups
(and moves in) are answered 507 `server_full`; past the total, uploads too.

### Cloudflare free plan

A household's sync fits in the free plan. These are the free limits you would meet first, most
likely first (Cloudflare's figures as of December 2026; check their pricing pages):

1. **10 ms of CPU per request.** Small sync packets use well under that. A large photo packet
   (several MB) has to be read, parsed and signature-checked, which in local measurements took
   around 20 ms for a 5 MB packet, so big photos may be refused on the free plan. The Workers Paid
   plan ($5 a month) raises the CPU limit.
2. **50 subrequests per request** (every D1 query and R2 read counts). The server keeps each answer
   inside that: packets over 128 KiB (pictures, snapshot parts, big change batches) are stored in R2,
   and one download answer carries at most 20 of them and at most 30 reads in all (one D1 query per run
   of smaller packets), with `"more": true` for the rest.
3. **D1: 100,000 rows written and 5 million rows read per day, 5 GB in all, 500 MB per database.**
   Each upload writes a few rows (the packet and one row per receiving device). When a daily limit
   is reached, requests fail until midnight UTC.
4. **100,000 requests per day** for all of the account's Workers.
5. **R2: 10 GB-month of storage, 1 million writes and 10 million reads per month.**
6. **5 Cron Triggers per account.** This server uses one.

Packets are deleted once every device has them, and after 60 days at the latest, so storage stays
small.

## Differences between the two versions

The API, answers, error codes, limits and retention are the same. Where they differ:

- **Packets over 128 KiB** are stored in R2 on Workers and in the database on PHP. Clients see no
  difference. (Packets stored before this limit was lowered stay where they are; both kinds are read
  the same way.)
- **Downloads:** Workers puts at most 20 packets over 128 KiB (and at most 30 reads) in one
  `GET /v1/packets` answer and sets `"more": true`; PHP returns up to `limit` packets but at most 8 MB of them (at
  least one). A client that keeps fetching while `more` is true gets the same packets in the same order from both.
- **Inline storage on Workers:** packets up to 128 KiB stay in D1 while the group holds less than 64 MB and the
  server less than 256 MB inline; past that they go to R2 too (D1's free database is 500 MB, and a full database stops
  every write on the server).
- **Per-IP request brake:** Workers counts every request in memory; PHP counts, in the database,
  only requests that need no token and requests whose token is refused (a request with a good token
  writes no row).
- **Migrations:** Workers checks them once per isolate; PHP checks them once per new set of migration
  files and writes a stamp file (`.mmcc-migrated-<hash>` next to the config file, or in PHP's temporary folder when
  that folder isn't writable). Deleting the stamp makes the next request check again; a request that finds a table
  missing deletes it by itself. Both skip a statement whose change is already there (a run that stopped half way).
- **Caller address** for rate limits: PHP uses `REMOTE_ADDR` (or, from a `trusted_proxies` address,
  `CF-Connecting-IP` / `X-Forwarded-For`), Workers uses Cloudflare's `CF-Connecting-IP`. Both count an IPv6 address
  by its /64.
- **Occasional cleanup:** PHP runs it after 1 answer in 200, once the answer has gone out (for installs without a cron
  job); Workers leaves it to the Cron Trigger.
- **Compression:** PHP gzips answers over 1 KB for clients that ask (`Accept-Encoding: gzip`); on Workers
  Cloudflare does it.

## Test

Unit-level PHP tests:

```sh
mysql -uroot -e "CREATE DATABASE mmcc_test; CREATE USER 'mmcc'@'localhost' IDENTIFIED BY 'testpw'; GRANT ALL ON mmcc_test.* TO 'mmcc'@'localhost'"
php tests/run.php        # env MMCC_TEST_DSN / MMCC_TEST_USER / MMCC_TEST_PASS to override
```

The shared HTTP suite, run against each version on your own machine (nothing is deployed):

```sh
sh tests/api/run-php.sh                         # PHP's built-in server + the mmcc_test database
(cd workers && npm install) && sh tests/api/run-workers.sh   # wrangler dev, local D1 and R2
sh tests/api/run-move.sh                        # moves between two servers: PHP→PHP, Workers→Workers and both mixes
```

`run-move.sh` also needs a second test database, `mmcc_test2`, with the same user (ports: `MOVE_PHP1`, `MOVE_PHP2`,
`MOVE_W1`, `MOVE_W2`). `run-workers.sh` also runs `tests/api/workers-r2.mjs` (envelopes kept in R2: a lost object, the
daily sweep). `run-php.sh` and `run-workers.sh` also run `tests/api/held.mjs`, and `run-move.sh` also runs
`tests/api/move-held.mjs` for every pair (`dh_sig` in orders, `pwp2`, `pwp` refused). `run-workers.sh` also checks
migration 006 on D1 (same statement as the PHP file, clears a stored `pwp`, re-runnable). `node tests/version.mjs` checks that `workers/VERSION` matches `VERSION`. The GitHub workflow Tests runs
all of these except `tests/release/installer.php`.

`MMCC_TEST_PREFIX=mmcc_` runs `tests/run.php` and `run-php.sh` with a table prefix (config `table_prefix`).

Releases, installer and plugin (no network; fake release folders signed with a throwaway key):

```sh
php tests/migrations.php          # migrations stay readable by the previous release
php tests/release/run.php         # updater: signature, SHA-256, levels, roll back, lock, pruning
php tests/release/installer.php   # mminstall.cpanel.php against a fake cPanel API (needs root on the local MariaDB)
php tests/release/wordpress.php   # the plugin's config, folder, shim and update filters, WordPress stubbed
node tests/api/deploy-script.mjs  # workers/deploy.mjs against a fake wrangler
```

Both runners start the server in a test mode that lets the suite set the clock and the caller's
address. Never turn test mode on for a real server (`'test_mode' => true` in the PHP config, or
`MMCC_TEST_MODE=1` on Workers): it would let anyone get around the rate limits.

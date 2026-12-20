# medmanager-cloud

Cloud Connect server for MedManager: a blind relay that holds end-to-end encrypted sync packets
between a user's paired devices. The server never sees medication data, only encrypted packets.

- Protocol (shared with the app and the KOReader plugin): [PROTOCOL.md](PROTOCOL.md)

Anyone can run their own server. There are two versions with the same HTTP API, and the same
test suite checks both:

| Version | Runs on | Storage | Folder |
| --- | --- | --- | --- |
| PHP | Any web host with PHP 8 and MariaDB or MySQL (shared cPanel hosting, a VPS, a container) | MariaDB | `src/`, `public/`, `migrations/`, `bin/` |
| TypeScript | Cloudflare Workers (the free plan works for a household, see below) | D1 (SQLite) for records, R2 for packets over 128 KiB | `workers/` |

Pick one. Devices paired on one server don't carry over to another: to move, point the app at
the new server and pair the devices again.

## Known servers

[`servers/servers.json`](servers/servers.json) lists the known servers, and
[`servers/servers.md`](servers/servers.md) is the same list for people. The apps load the JSON in
Cloud Connect (Load the list of servers) from the `server-list` release
(<https://github.com/pigmephasemonkey/medmanager-cloud/releases/download/server-list/servers.json>),
or from this repository's `main` branch if the release can't be reached. A typed address always works.

To add or change a server, edit `servers/servers.json`, run `node servers/build.mjs --write` (it checks
the list with the same rules the apps use and writes `servers.md`) and `node tests/servers.mjs`. On
`main`, the Server list workflow uploads both files to the `server-list` release.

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
  `smoke.mjs`, a read-only check of a deployed server.

## Deploy the PHP version

Needs PHP 8 with the `pdo_mysql` and `openssl` extensions, and MariaDB or MySQL (tested with
PHP 8.3 and MariaDB 10.11). There is no build step.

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

   (or add `"vars": {"PUBLIC_URL": "..."}` to your own copy of `wrangler.jsonc`).
6. Deploy prints the address, `https://medmanager-cloud.<your-subdomain>.workers.dev`. Check it with
   `node ../tests/api/smoke.mjs <that address>`. To use your own domain, add a Custom Domain to the
   Worker in the dashboard.

The tables are created on the first request. The hourly cleanup runs from the Cron Trigger in
`wrangler.jsonc`; no other cron job is needed.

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
  `GET /v1/packets` answer and sets `"more": true`; PHP returns up to `limit` packets of any size. A
  client that keeps fetching while `more` is true gets the same packets in the same order from both.
- **Per-IP request brake:** Workers counts every request in memory; PHP counts, in the database,
  only requests that need no token and requests whose token is refused (a request with a good token
  writes no row).
- **Migrations:** Workers checks them once per isolate; PHP checks them once per new set of migration
  files and writes a stamp file (`mmcc-migrated-<hash>` in PHP's temporary folder). Deleting the stamp
  makes the next request check again; a request that finds a table missing deletes it by itself.
- **Caller address** for rate limits: PHP uses `REMOTE_ADDR`, Workers uses Cloudflare's
  `CF-Connecting-IP`.
- **Occasional cleanup** (1 request in 200): PHP runs it before answering, Workers runs it after
  the answer is sent.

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

`run-move.sh` also needs a second test database, `mmcc_test2`, with the same user.

Both runners start the server in a test mode that lets the suite set the clock and the caller's
address. Never turn test mode on for a real server (`'test_mode' => true` in the PHP config, or
`MMCC_TEST_MODE=1` on Workers): it would let anyone get around the rate limits.

# Moving a sync group to another server (design for review)

Status: proposal, 2026-12-14. Nothing here is built. It extends `PROTOCOL.md` (v1) and would become its §11.

## 1. What it does

A writer device moves its whole sync group (the group record, every device's keys and approvals, the
password settings and the recovery backup) from one Cloud Connect server ("old") to another ("new").
No device re-pairs. **No data packets move**: the old server deletes its mailbox when the move commits.

Both servers must accept the **same signed move order** before either one changes for good. The servers
never call each other: the device carries each server's signed receipt to the other (device-relayed
two-phase commit). This works when a host blocks server-to-server traffic or answers machines with a
bot check page.

If the old server is unreachable, there is no move: the fallback stays a manual re-pair on the new server.

## 2. Facts from the current code this relies on

Checked against `medmanager-cloud` main (38041be) and the app's release branch (22b5b0f).

| Fact | Where |
| --- | --- |
| A server holds only: group id, epoch, `kdf` (salt, iterations), each device's `sign_pub`, `dh_pub`, encrypted name, status, view-only flag, `approved_by`, `approval` signature, plus packets, pairings, tokens, the recovery backup | `migrations/001_init.sql`, `002_resync_since.sql` |
| The password and group key `GK` never reach a server, so **servers cannot compare passwords**. "Same password" can only be proven by devices | PROTOCOL §2 |
| The Windows/Android app keeps the password key `PK` in its identity file; the KOReader plugin does **not** keep `PK`, only `GK` and a `peers` key list | `CloudIdentity.PasswordKey`; `cloud.lua` join |
| Device ids are a global primary key on a server (`devices.id`), not per group. A revoked device keeps its row | `001_init.sql`, `deviceRevoke` |
| The group creator has no approval (`approved_by` NULL); every other device has an approval signed by its approver over `"mmcc v1 approve\n" + group + "\n" + device + "\n" + view_only` | `createGroup`, `pairingApprove` |
| The app reads sender keys and view-only flags from `GET /v1/devices` each round and does not check approval chains or keep its own copy of the device list (the KOReader plugin keeps `peers`) | `CloudConnect.Receive` |
| The server address is stored per device: `CloudIdentity.Server` (app), `server` setting (KOReader) | |
| Servers can verify P-256 signatures but have no signing key of their own today. PHP has `openssl_sign`; Workers has WebCrypto `sign` (raw r‖s, needs the existing DER conversion in reverse) | `App::verify`, `workers/src/ecdsa.ts` |
| The recovery backup helpers and endpoints exist, but no app screen calls `PutBackup` yet | `CloudClient.cs`, `CloudCrypto.cs` |

## 3. Server signing keys and how devices trust them

- Each server gets one new secret: a P-256 private key, **`MOVE_KEY`** (PHP config `move_key`, Workers
  secret `MOVE_KEY`, both base64url PKCS#8 DER). It signs move receipts and nothing else.
- New endpoint `GET /v1/server` (no auth) → `{"version","url","sign_pub","move":true}`. `url` comes from a
  new config value `public_url` (Workers: var `PUBLIC_URL`), so a server knows its own address and can
  refuse orders meant for another. Without `MOVE_KEY` the answer has `"move":false` and every move endpoint
  answers `501 move_unsupported`.
- **Trust:** the initiating device fetches both servers' `sign_pub` over HTTPS and writes them into the
  signed order. From then on every party checks receipts against the keys **in the order**, not against
  anything a server says later. Other devices trust those keys because a device they already know signed
  the order. This is trust on first use, and that is enough here: receipts exist to prove that both
  servers accepted the identical order and committed in the right sequence. They do not protect against a
  writer device that lies, which can already revoke or rekey the group today.
- Key rotation: a server can change `MOVE_KEY` between moves. A move in flight keeps working only with the
  key named in its order, so don't rotate during one.

## 4. Message formats

All binary is base64url without padding, signatures are ECDSA P-256 / SHA-256 / DER as in PROTOCOL §1.
Signed JSON always travels as an exact string, like `p` in §7.2, so every party hashes the same bytes.

### 4.1 Move order (made and signed by a writer device)

```json
{"v":1,"type":"move","group":"<id>","epoch":3,
 "kdf":{"alg":"pbkdf2-sha256","iter":600000,"salt":"<b64u>"},
 "from":{"url":"https://medmanager.stealthit.ca","sign_pub":"<server SPKI>"},
 "to":{"url":"https://medmanager-cloud.jbrowatzke.workers.dev","sign_pub":"<server SPKI>"},
 "devices":[{"id","sign_pub","dh_pub","name","status":"approved"|"revoked","view_only",
             "approved_by","approval","created"}],
 "by":"<initiating device id>","created":1797300000000,"expires":1797300900000,
 "nonce":"<16 random bytes>"}
```

- `devices`: every **approved and revoked** device of the group, in `created` order, exactly as the old
  server lists them (pending devices are left out). Revoked rows travel so their ids can't rejoin and the
  approval chain stays checkable.
- `expires` ≤ `created` + 15 minutes. It bounds both prepares and the old server's commit.
- Order hash `H = hex(SHA-256(UTF-8 bytes of the order string))`.

Wire form (what the device sends to both servers):

```json
{"o":"<order JSON string>",
 "s":"<sig by 'by' over \"mmcc v1 move-order\\n\" + o>",
 "gkp":"<b64u HMAC-SHA256(HKDF(GK_epoch, info=\"mmcc v1 move-gk\"), H)>",
 "pwp":"<b64u HMAC-SHA256(HKDF(PK, info=\"mmcc v1 move-pw\"), H)>"}
```

- `gkp` proves the signer holds the current group key; `pwp` proves it used the group's password.
  **Servers store and pass on both proofs but can't check them** (they hold neither key). Other devices
  check them (§6.3): app devices check both, the KOReader plugin checks `gkp` (it doesn't keep `PK`).
- Before signing, the app asks the user to type the group password, derives `PK` with the group's salt and
  iterations, and compares it with its stored `PK`. A wrong password stops the move on the device. This is
  how "the same password on both servers" is enforced: both servers must hold the identical `kdf` (§5.1,
  §5.2), and every device confirms the proof made from that password.

### 4.2 Receipts (signed by a server)

```json
{"r":"<receipt JSON string>","s":"<sig by server MOVE_KEY over \"mmcc v1 move-receipt\\n\" + r>"}
```

Receipt JSON:

```json
{"v":1,"order":"<H>","group":"<id>","server":"<its public_url>","phase":"<phase>","at":<ms>, ...}
```

| Phase | Signed by | Extra fields | Meaning |
| --- | --- | --- | --- |
| `prepared-in` | new | — | New server checked the order and holds the group as `importing` |
| `prepared-out` | old | — | Old server checked the order and froze the group |
| `committed-out` | old | `resync` (device ids), `backup` (`{"token_hash","blob"}` or null) | Old server has seen new's `prepared-in`, marked the group moved and dropped its packets. This is the decision point |
| `activated-in` | new | — | New server has seen old's `committed-out` and turned the group on |
| `abandoned-in` | new | — | New server will never activate this order |
| `reverted-out` | old | `resync` | Old server took the group back after new abandoned it |

`resync` lists the devices that still had undelivered packets when old dropped them; the new server sets
`needs_resync` for them, so a writer sends them a snapshot (a merge, so it is safe). `backup.blob` is the
client-encrypted backup (`K_bk` needs `PK` and the recovery key), decrypted only from the old server's own
at-rest layer; the new server re-encrypts it with its `SERVER_KEY`.

## 5. Server endpoints and state machine (both PHP and Workers)

New migration `003_move.sql`: `sync_groups.state` (`active` default, `moving_out`, `moved`, `importing`,
`abandoned`) and a table `moves (order_hash PK, group_id, role 'out'|'in', order_text, order_sig, gkp, pwp,
state, expires, receipt_prepared, receipt_final, peer_receipt, resync, backup_enc, created, updated)`.
Every endpoint is keyed by `H`, so a repeat of the same call returns the same stored answer (idempotent).

### 5.1 Old server (role `out`)

`POST /v1/move/prepare-out` (token, writer) body: the wire form.
Checks: `by` = the token's device; `group`, `epoch`, `kdf` equal the stored ones; `from.url` = own
`public_url` and `from.sign_pub` = own key; `devices` equals its own approved + revoked rows field by field;
`s` verifies with `by`'s stored key; `now < expires`; group is `active` and has no other move in flight
(`409 move_in_progress` with the other `H`).
Effect: group → `moving_out`; open pairings cancelled and pending devices removed. Returns `prepared-out`.

While `moving_out`: packet **uploads**, pairing, approve, revoke, epoch change and backup changes answer
`409 group_moving`. Fetch and ack keep working, so devices can drain their mailbox.

`POST /v1/move/commit-out` (token, writer) body `{"order":"<H>","peer":<prepared-in receipt>}`.
Checks: the move is `moving_out`, `now < expires`, the receipt verifies with `to.sign_pub` from the order,
its `order` = `H`, `phase` = `prepared-in`, `server` = `to.url`.
Effect, in one transaction: compute `resync` (approved devices with unacked deliveries), then delete
everything the old server holds for the group except the move record: packets and deliveries (Workers:
also the R2 bodies), pairings, tokens, challenges, the recovery backup, the device rows and the group row.
The `moves` row keeps the order (with its device list), the proofs, both receipts and `resync`. Returns
`committed-out` (with `resync` and `backup`).

`POST /v1/move/abort-out` (token, writer) `{"order":"<H>"}`: only while `moving_out` → back to `active`.
Any request that finds a `moving_out` move past `expires` treats it as aborted first, so the freeze
ends on time; the hourly cron only tidies the rows.

`POST /v1/move/revert-out` (signed request, §7.2, by a writer in the stored order, since the group's
tokens are gone) `{"order":"<H>","peer":<abandoned-in receipt>}`: only while the move is committed.
Recreates the group and its devices from the stored order and sets `needs_resync` for every approved
device, since the packets are gone. The recovery backup is not restored; a writer can upload it again.
Returns `reverted-out`.

**After the commit, the old server keeps only the move record, for 180 days** (Jay, 2026-12-14). Cron then
deletes it. Because the device rows are gone, a device that comes back later finds its token refused
(`401`), asks for a new challenge, and `POST /v1/auth/challenge` answers `410 group_moved` (with no
details) when its id is in a stored order. The device then reads the record with
`POST /v1/move/lookup`, a signed request (§7.2) whose `device` must be in the order's device list:
`{"group","device":{"id","sign_pub"},"ts"}` → `{"o","s","gkp","pwp","committed":<committed-out receipt>}`.
It is rate limited per IP like `backup/fetch`.

### 5.2 New server (role `in`)

`POST /v1/move/prepare-in` (no token: the devices have none here yet) body: the wire form. Rate limited per
IP like group creation (10 per hour).
Checks: `to.url` = own `public_url`, `to.sign_pub` = own key; `now < expires`; `by` is an approved,
not-view-only device in `devices` and `s` verifies with its `sign_pub`; every device id = first 16 bytes of
SHA-256 of its `sign_pub`; **approval chain**: exactly one device with `approved_by` null (the creator),
every other approval verifies under its approver's `sign_pub` from the list, and the approver is in the
list; the group id is unknown here, or belongs only to an earlier `importing` or `abandoned` attempt of
this same group (`409 group_exists` otherwise); device ids already on this server follow §5.4.
Effect: insert the group (`state = importing`, same id, epoch, kdf) and the devices (same status,
view-only, approval, encrypted name). Returns `prepared-in`. Nothing about the group is usable yet: tokens
are refused for `importing` groups.

`POST /v1/move/activate-in` (no token) `{"order":"<H>","peer":<committed-out receipt>}`.
Checks: the move is `importing`; the receipt verifies with `from.sign_pub` from the stored order, `order` =
`H`, `phase` = `committed-out`. There is no expiry check here: old's commit already happened inside the
window, and activation must stay possible after it.
Effect: group → `active`; `needs_resync` + `resync_since` for the listed devices; store the backup.
Returns `activated-in`. Anyone holding old's signed commit can call it, which is the point: any device that
learns of the move can finish it.

`POST /v1/move/abandon-in` (no token) `{"order":"<H>","s":"<sig by any writer in the order over
\"mmcc v1 move-abandon\\n\" + H>"}`: only while `importing` → `abandoned` (the group and device rows are
deleted, the move row kept). Returns `abandoned-in`. Cron abandons `importing` moves 30 days after
`expires`.

### 5.3 States

```
old:  active --prepare-out--> moving_out --commit-out--> moved --revert-out--> active
                                  |                         (needs new's abandoned-in)
                                  +--abort-out / expiry--> active
new:  (none) --prepare-in--> importing --activate-in--> active
                                  +--abandon-in / 30 days--> abandoned
```

Rules that keep it safe: old commits only after seeing new's `prepared-in`; new activates only after
seeing old's `committed-out`; once new is active it can't be abandoned, and once abandoned it can't
activate. So the two servers can never both be live for the group, and the group can't be lost: the only
in-between state (old `moved`, new `importing`) is finished by whichever device next talks to the old server.

### 5.4 Device ids already on the new server

Rule (Jay, 2026-12-14): a device id that already exists on the new server is accepted only when it belongs
to the same pairing. Any other clash stops the move with a clear error.

A device id is derived from the device's signing key, so the same id means the same key. The new server
never sees the password, so it checks "same pairing" with what it can see. It accepts the existing row only
when all of these hold:

- the row is in the same group id as the order;
- that group's stored `kdf` (a random salt and the iteration count, fixed when the group was made) equals
  the order's `kdf`;
- the stored `sign_pub` equals the order's;
- that group is not live there: it is left over from an earlier move attempt of this group (`importing` or
  `abandoned`).

Then the leftover rows are replaced by the new import. The password itself is proven by `pwp`, which every
app device checks before it switches (§6.3).

Any other clash, such as the id being in another group or in a live copy of this group, answers
`409 device_exists` with the device id and the reason, and nothing is imported. The app shows: "<device name>
is already in another sync group on <new server>. Leave that group on that device, then try the move again."

When a clash can happen, from the code: the Windows/Android app makes new device keys every time it creates
or joins a group (`DeviceKeys.New()` in `CreateGroup` and `Join`). Two Android user profiles keep separate
app data, so they always have different keys and ids, even on the same phone, and can't clash. The KOReader
plugin keeps one device key for good (`Cloud:device()`; leaving a group doesn't clear it), so an e-reader
that once joined a group on the new server and left it (its row stays as revoked) is the realistic clash.

Suggestion, not part of this design: have the KOReader plugin make a new device key when it joins a group, as
the app already does. A clash could then only come from an earlier attempt of the same move.

## 6. Device side

### 6.1 Initiating a move (Windows and Android app, writers only)

New "Move to another server" in the Cloud Connect page.

1. User enters the new address. The app reads `GET /v1/server` and `GET /v1/ping` on both; both must say
   `"move":true`. It shows the new address back for confirmation.
2. User types the group password; the app checks it against the stored `PK` (§4.1).
3. The app reads `GET /v1/devices` and `GET /v1/groups/self` on the old server and builds the order.
   The device list it signs is the one it just read, compared with its own cached list (§6.4): any device
   it doesn't recognise stops the move with a warning.
4. `prepare-in` on new, then `prepare-out` on old. New goes first so a refusal from the new server (id
   clash, rate limit, bot check page) never freezes the old one.
5. Drain: one normal fetch round on the old server, so this device has everything addressed to it.
6. `commit-out` on old with new's receipt, then `activate-in` on new with old's receipt.
7. Switch `Server` to the new address, pin `to.sign_pub`, log in on the new server, run a normal sync round.
   Its unsent outbox goes to the new server as usual.

The app writes the order, proofs and each receipt into its identity file **before** each next call
(`PendingMove`), so a crash or lost connection resumes at the same step with the same `H`. Any failure
before step 6 calls `abort-out` (if prepared) and `abandon-in`.

The KOReader plugin doesn't start moves: in v1 it only joins (PROTOCOL §10), so this menu item can't be
mirrored there.

### 6.2 Uploads refused during the freeze

`409 group_moving` on an upload is not an error: the changes stay in the outbox and go to the new server
after the switch. The app already keeps the outbox when an upload throws (`MarkSent` runs only after every
part went up), so the only change is to show "moving" instead of a sync error, in both clients.

### 6.3 Other devices following the move (app and KOReader)

When the old server answers `410 group_moved` (from `auth/challenge`, after its token stopped working), the
device reads the record with `POST /v1/move/lookup` and:

1. Checks `s` with the `by` device's key from **its own cached device list**, not the server's.
2. Checks `gkp` with its own group key; app devices also check `pwp` with their stored `PK`.
3. Checks the `committed-out` receipt with `from.sign_pub` from the order, and that `from.url` is the
   server it was using.
4. Calls `activate-in` on the new server with that receipt (harmless if already active).
5. Asks the user: "Your sync group moved to <new address>. Switch?" Only on yes: set the server, pin its
   key, log in, sync.
6. On the first `GET /v1/devices` from the new server, compares the list with the order's `devices`.
   An extra or changed device is shown as a warning and that device's packets are ignored.

Any check that fails: no switch, and the device shows that the move record could not be verified. The user
can still re-pair by hand.

### 6.4 Small additions both clients need

- The app keeps its own copy of the group's device list (id, `sign_pub`, view-only), like the plugin's
  `peers`, updated each round. Today it trusts `GET /v1/devices` every time.
- Both clients check approval chains on the device list (§5.2 rule), on every round. This is cheap, closes
  an existing gap, and is what makes "add a rogue device during a move" detectable.
- Identity fields: `PendingMove` (order, proofs, receipts, step), `ServerSignPub`.

### 6.5 Recovery backup

Moved by the servers inside `committed-out` (§4.2), unchanged for devices: same group id, same `kdf`, same
`R`, so an existing recovery code keeps working against the new server. Today no app screen makes a backup,
so in practice this carries nothing until that screen exists.

## 7. Failures, retries and rollback

| Where it stops | State left | What happens |
| --- | --- | --- |
| `prepare-in` refused | Nothing changed | Device shows the reason (id clash, bot check, rate limit) |
| `prepare-out` refused or never sent | New `importing` | Device calls `abandon-in`; otherwise cron abandons it after 30 days |
| Crash after both prepares | Old frozen, new `importing` | Device resumes from `PendingMove`. If it doesn't come back before `expires`, old unfreezes by itself and new is abandoned later. Freeze lasts at most 15 minutes |
| `commit-out` lost in transit | Old may or may not be `moved` | Device repeats `commit-out` with the same `H`; the stored receipt comes back if it already committed |
| Crash after `commit-out` | Old `moved`, new `importing` | Device resumes and activates. If it never comes back, the next device that contacts the old server gets `410` and activates (§6.3 step 4) |
| New server gone after `commit-out` | Old `moved` | A writer gets `abandon-in` if the new server is reachable, then `revert-out` on old. If the new server is gone for good: manual re-pair |
| Old server down | Nothing changed | No move possible; re-pair on the new server by hand |
| Device offline longer than 180 days | Old record deleted | Manual re-pair |

Replays and repeats are harmless because every endpoint is keyed by `H` and returns its stored result.

## 8. Threats

| Threat | Defence |
| --- | --- |
| Someone points devices at their own server | The order must be signed by a device the follower already knows (§6.3 checks against its own cache), carry a valid `gkp` (needs `GK`) and old's signed commit; the user confirms the address. A compromised old server can't forge any of these; at worst it withholds the record, and the fallback is a re-pair |
| A rogue device is added during the move | Old checks the order's device list equals its own; new checks every approval chain; followers compare the new server's list with the signed order and with their cache |
| Replay of an order or receipt | Each order has a nonce, a 15-minute expiry and the current epoch; receipts sign `H` and name their server; `from`/`to` URLs and keys bind the order to two servers, so it can't be replayed to a third |
| Stolen unlocked writer device | It can already revoke and rekey today. The move additionally needs the password typed, and every other device asks its user before switching. Revoke the stolen device afterwards on the new server (this rekeys) |
| Split brain (both servers live) | Commit order in §5.3: old decides first, new only follows old's signed decision; abandoned and activated are exclusive |
| Theft of a server's `MOVE_KEY` | Lets someone forge that server's receipts, but an order still needs a device signature and `GK`. Rotate the key between moves |
| Someone reading a move record | `move/lookup` needs a signature from a device in the order; the record holds only public keys, encrypted names, proofs and receipts |
| Abuse of the unauthenticated new-server endpoints | `prepare-in` is rate limited and needs a device-signed order; `activate-in` needs old's signature; `abandon-in` needs a writer's signature |
| The server learning the password | Unchanged: no password, `PK` or `GK` reaches any server. Proofs are HMACs over `H` |

Metadata note: the new server learns the same metadata the old one had (group size, device keys,
encrypted names), nothing more.

## 9. Decisions

1. **Device id already on the new server**: decided by Jay on 2026-12-14. Accepted only for the same pairing,
   otherwise the move stops with an error (§5.4).
2. **What the old server keeps**: decided by Jay on 2026-12-14. Only the move record, for 180 days; every
   other record of the group is dropped when the move commits (§5.1).
3. **Freeze window**: decided by Jay on 2026-12-14, 15 minutes. The freeze is the time between the old
   server's prepare and its commit. During it the old server refuses new uploads, so changes made then wait
   in each device's outbox and go to the new server after the switch. Syncing down still works. A normal move
   takes seconds; 15 minutes is the most it can last if the device stops part way. The old server checks the
   expiry on every request, so the limit holds even though cleanup runs only hourly (Cron Trigger on Workers,
   `bin/cron.php` on cPanel).

## 10. Size estimate (my estimate, not measured)

| Part | Work | Rough size |
| --- | --- | --- |
| PHP server | migration 003, 8 endpoints, `GET /v1/server`, freeze/410 checks in existing endpoints, signing, cron | ~400 lines |
| Workers server | the same in TypeScript, D1 schema, R2 cleanup, DER signing | ~450 lines |
| Shared API suite | a two-server harness (PHP→PHP, Workers→Workers, PHP→Workers) and about 60 new checks | ~450 lines |
| PROTOCOL.md §11 | this document, tightened | — |
| App (C#) | client calls, order and proofs, resumable initiator, follower checks, device cache and approval chain check, Cloud Connect UI (move dialog, progress, "group moved" prompt), tests | ~1,200 lines with tests |
| KOReader plugin | follower path only (410, checks, prompt, switch), approval chain check, the 409 message, tests | ~350 lines with tests |

About 2,800 lines in total, with the app being the largest part. The server side is roughly a third of the
work and can be built and tested on its own first, since nothing calls the new endpoints until the app does.

Related: the app's fix for the host's bot check page (branch `claude/cloud-connect-host-check`, not merged)
matters here too. A move from medmanager.stealthit.ca needs the device to reach that host, so the bot check
has to let the app through first.

## 11. Alternative not chosen

Direct server-to-server calls (old pushes the group to new and both confirm) were considered. They need
each server to reach the other, which fails when either host puts a bot check or firewall in front of
machine traffic, and they need servers to authenticate each other with a shared secret set up beforehand.
The device-relayed form gives the same "both agreed or nothing changed" guarantee without that.

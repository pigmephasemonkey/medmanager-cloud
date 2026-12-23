# Moving a sync group to another server (design for review)

> December 2026: `pwp` below is removed. Orders carry `pwp2` (password key and group key) instead, servers refuse
> `pwp` and never return it; see PROTOCOL.md §11.2. This document is kept as the original design.

Status: built, 2026-12-14 (PHP and Workers servers; the wire reference is `PROTOCOL.md` §11). Where the build differs: the old server deletes the group row at commit and keeps the device ids of the order for the `410` answer; a replaced `importing` attempt gets an `abandoned-in` receipt; a rotated device's name is re-sealed for its new id.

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
 "devices":[{"id","sign_pub","dh_pub","name","status":"approved"|"revoked"|"rotated","view_only",
             "approved_by","approval","replaced_by","created"}],
 "by":"<initiating device id>","created":1797300000000,"expires":1797300900000,
 "nonce":"<16 random bytes>"}
```

- `devices`: every **approved, revoked and rotated** device of the group, in `created` order, exactly as
  the old server lists them (pending devices are left out). Revoked and rotated rows travel so their ids
  can't rejoin and the approval chain stays checkable. `rotated` and `replaced_by` come from key rotation
  (§5.5).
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
`abandoned`); `devices.replaced_by` and `devices.rotate_request` with a new status `rotated` (§5.5); a table
`retired_devices (group_id, id, sign_pub, dh_pub, name, status, view_only, approved_by, approval,
replaced_by, created; PK group_id + id)` (§5.4); and a table `moves (order_hash PK, group_id, role 'out'|'in', order_text, order_sig, gkp, pwp,
state, expires, receipt_prepared, receipt_final, peer_receipt, resync, backup_enc, created, updated)`.
Every endpoint is keyed by `H`, so a repeat of the same call returns the same stored answer (idempotent).

### 5.1 Old server (role `out`)

`POST /v1/move/prepare-out` (token, writer) body: the wire form.
Checks: `by` = the token's device; `group`, `epoch`, `kdf` equal the stored ones; `from.url` = own
`public_url` and `from.sign_pub` = own key; `devices` equals its own approved, revoked and rotated rows field by field;
`s` verifies with `by`'s stored key; `now < expires`; group is `active` and has no other move in flight
(`409 move_in_progress` with the other `H`).
Effect: group → `moving_out`; open pairings cancelled and pending devices removed. Returns `prepared-out`.

While `moving_out`: packet **uploads**, pairing, approve, revoke, key rotation, epoch change and backup changes answer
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
list and is either a writer or the device's own predecessor (a `rotated` row whose `replaced_by` is this
device, with the same view-only flag, §5.5); the group id is unknown here, or belongs only to an earlier `importing` or `abandoned` attempt of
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

Rules (Jay, 2026-12-14): a device id that already exists on the new server is reused when it belongs to the
same pairing. Any other clash is fixed by giving that device a new key and trying the move again, instead of
stopping the move.

A move itself does not change any device's key: every device signs in to the new server with the key it
already has, which is what lets devices that are offline during the move follow it later (§6.3). So the
signed device list is the group's current list, and a clash comes from an id that already exists on the new
server. Only a clashing device gets a new key, and only that changes the list.

**Same pairing.** A device id is derived from the device's signing key, so the same id means the same key.
The new server never sees the password, so it checks "same pairing" with what it can see. It accepts the
existing row only when all of these hold:

- the row is in the same group id as the order;
- that group's stored `kdf` (a random salt and the iteration count, fixed when the group was made) equals
  the order's `kdf`;
- the stored `sign_pub` equals the order's;
- that group is not live there: it is left over from an earlier move attempt of this group (`importing` or
  `abandoned`).

Then the leftover rows are replaced by the new import. The password itself is proven by `pwp`, which every
app device checks before it switches (§6.3).

**Revoked and rotated rows.** These devices can't sign in any more; their rows travel only so approval chains
stay checkable. When such an id is already taken on the new server, the new server keeps the row in
`retired_devices` for this group instead, and `GET /v1/devices` lists it with the group's other rows. This is
not a clash and needs nothing from any device.

**Approved rows (the re-key path).** `prepare-in` answers `409 device_exists` with
`{"clashes":[{"id","reason"}]}` and imports nothing. The new server is always prepared first, so the old
server is not frozen at this point and nothing has to be undone. Then:

1. For each clashing device, the initiating device sends a signed rotate request to the old server (§5.5).
   If the initiator is itself in the list, it rotates its own key straight away.
2. Each clashing device rotates on its next sign-in to the old server (every device signs in at least
   hourly while it syncs).
3. The initiator watches the old server's device list. When every clashing id shows as `rotated` with a
   `replaced_by`, it builds a **new order** from the current list, signs it and makes new proofs, and sends
   `prepare-in` again.

The order has to be signed again: its device list now has new rows and the old rows changed to `rotated`, so
the old order's signature, hash and proofs no longer match what the old server holds (`prepare-out` compares
the list field by field). The new order gets a new nonce, `created` and `expires`, so the 15-minute window
starts again from the retry. The password is not asked again within the same move attempt: the app checked
it at the start and holds `PK`, so it can make `pwp` for the new hash.

The re-keyed device stays approved without a new pairing code: its new key is approved by its own old key,
in the normal approval format, with the same view-only flag (§5.5). Servers and clients accept that link in
the approval chain (§5.2, §6.4). Nobody new learns the group key, so there is no new key epoch.

Limits:

- each device rotates at most once per move attempt;
- `prepare-in` is tried at most 3 times per move attempt;
- if the new server reports a clash for a key that was just made, the move stops with an error. A fresh
  random key can't realistically clash, so this points to a faulty or hostile server, and the app says so;
- while the app waits for a device that is offline, nothing is frozen. The move dialog shows "Waiting for
  <device name> to come online" with three choices: keep waiting (the request stays valid for 7 days), revoke
  that device and continue, or cancel the move.

How likely a clash is now: both clients make a new random key for every group they create or join
(decision 4 in §9), so a clash would need two random 128-bit ids to collide, which doesn't happen in
practice. Today's KOReader plugin keeps one device key for good (`Cloud:device()`; leaving a group doesn't
clear it), so the realistic case is an e-reader with a key made before that change, which joined a group on
the new server earlier. The re-key path covers that case.

### 5.5 Changing a device's key (rotation)

A general device operation on both servers, used by the re-key path above.

`POST /v1/devices/{id}/rotate-request` (token, writer) `{"created":<ms>,"s":"<sig by the writer over
\"mmcc v1 rotate-request\n\" + group + \"\n\" + id + \"\n\" + created>"}`. The server stores it on the
device's row (`rotate_request`, with the writer's id) and returns it to that device as `"rotate":{...}` in its
next `POST /v1/auth/token` answer and in the `self` entry of `GET /v1/devices`. This is the server's message
to the device. The device acts on it only if the writer is a writer in **its own cached device list**, the
signature verifies, and `created` is less than 7 days old; otherwise it ignores it.

`POST /v1/devices/rotate` (token of the old key) `{"sign_pub","dh_pub","name","approval","proof"}`:

- `approval`: signed by the **old** key over the normal approval text, `"mmcc v1 approve\n" + group +
  "\n" + new id + "\n" + view_only`, with the device's current view-only flag;
- `proof`: signed by the **new** key over `"mmcc v1 rotate\n" + group + "\n" + old id + "\n" + new id`,
  so the server knows the caller holds the new key;
- `name`: the device's encrypted name, unchanged.

Checks: the new id is free (otherwise `409 device_exists`, and the device makes another key); the view-only
flag is unchanged; the group is `active`. Effect, in one transaction: insert the new row as approved with
`approved_by` = old id and `needs_resync` copied; set the old row to `rotated` with `replaced_by` = new id;
move the old id's undelivered deliveries to the new id; delete the old id's tokens, challenges and
`rotate_request`; cancel pairings the old id was approving. A repeat with the same new key returns the same
answer. The device keeps the group key, signs in with its new key and deletes the old private key.

Other devices learn the new key on their next `GET /v1/devices` round and accept it through the approval
chain rule. Packets the old key sent before the rotation stay valid; a `rotated` device's later packets
don't exist, since it can no longer sign in.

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
   clash, rate limit, bot check page) never freezes the old one. An id clash starts the re-key path (§5.4):
   the app waits for the clashing devices to rotate, then repeats steps 3 and 4 with a new order.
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
- Both clients accept a rotated device's new key when its approval is signed by its own predecessor with
  the same view-only flag (§5.5), and act on a valid rotate request from the server (verify, make keys,
  call `rotate`, sign in with the new key).
- The KOReader plugin makes a new device key for every group it joins and drops it when it leaves, as the
  app already does (decision 4 in §9).
- Identity fields: `PendingMove` (order, proofs, receipts, step, clashing ids, try count), `ServerSignPub`.

### 6.5 Recovery backup

Moved by the servers inside `committed-out` (§4.2), unchanged for devices: same group id, same `kdf`, same
`R`, so an existing recovery code keeps working against the new server. Today no app screen makes a backup,
so in practice this carries nothing until that screen exists.

## 7. Failures, retries and rollback

| Where it stops | State left | What happens |
| --- | --- | --- |
| `prepare-in` refused for an id clash | Nothing changed, nothing frozen | Clashing devices rotate their keys, then the app signs a new order and tries again, up to 3 tries (§5.4). If a device stays offline, the move waits; the user can revoke it or cancel |
| `prepare-in` refused for another reason | Nothing changed | Device shows the reason (bot check, rate limit) |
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
| A server invents clashes or rotate requests | A rotate request counts only when signed by a writer in the device's own cached list. Each device rotates at most once per move attempt, and a clash on a fresh key stops the move. The new key is approved by the same device's old key with the same view-only flag, so a rotation can't add a device or raise its rights; the worst case is extra key changes |
| Split brain (both servers live) | Commit order in §5.3: old decides first, new only follows old's signed decision; abandoned and activated are exclusive |
| Theft of a server's `MOVE_KEY` | Lets someone forge that server's receipts, but an order still needs a device signature and `GK`. Rotate the key between moves |
| Someone reading a move record | `move/lookup` needs a signature from a device in the order; the record holds only public keys, encrypted names, proofs and receipts |
| Abuse of the unauthenticated new-server endpoints | `prepare-in` is rate limited and needs a device-signed order; `activate-in` needs old's signature; `abandon-in` needs a writer's signature |
| The server learning the password | Unchanged: no password, `PK` or `GK` reaches any server. Proofs are HMACs over `H` |

Metadata note: the new server learns the same metadata the old one had (group size, device keys,
encrypted names), nothing more.

## 9. Decisions

1. **Device id already on the new server**: decided by Jay on 2026-12-14. Reused for the same pairing. Any
   other clash: the server tells that device to make a new key, and the move is tried again with a newly
   signed order, within the limits in §5.4.
2. **What the old server keeps**: decided by Jay on 2026-12-14. Only the move record, for 180 days; every
   other record of the group is dropped when the move commits (§5.1).
3. **Freeze window**: decided by Jay on 2026-12-14, 15 minutes. The freeze is the time between the old
   server's prepare and its commit. During it the old server refuses new uploads, so changes made then wait
   in each device's outbox and go to the new server after the switch. Syncing down still works. A normal move
   takes seconds; 15 minutes is the most it can last if the device stops part way. The old server checks the
   expiry on every request, so the limit holds even though cleanup runs only hourly (Cron Trigger on Workers,
   `bin/cron.php` on cPanel).
4. **KOReader device keys**: decided by Jay on 2026-12-14. The plugin makes a new device key for every
   group it joins, as the app already does, so clashes become practically impossible (§5.4).

## 10. Size estimate (my estimate, not measured)

| Part | Work | Rough size |
| --- | --- | --- |
| PHP server | migration 003, 10 endpoints (8 move, 2 key rotation), `GET /v1/server`, freeze/410 checks in existing endpoints, retired rows, signing, cron | ~480 lines |
| Workers server | the same in TypeScript, D1 schema, R2 cleanup, DER signing | ~540 lines |
| Shared API suite | a two-server harness (PHP→PHP, Workers→Workers, PHP→Workers) and about 75 new checks, including a forced clash | ~530 lines |
| PROTOCOL.md §11 | this document, tightened | — |
| App (C#) | client calls, order and proofs, resumable initiator, follower checks, device cache and approval chain check, re-key and retry, key rotation on request, Cloud Connect UI (move dialog, progress, waiting for a device, "group moved" prompt), tests | ~1,350 lines with tests |
| KOReader plugin | follower path (410, checks, prompt, switch), new key per group, key rotation on request, approval chain check, tests | ~450 lines with tests |

About 3,350 lines in total, with the app being the largest part. The server side is roughly a third of the
work and can be built and tested on its own first, since nothing calls the new endpoints until the app does.

Related: the app's fix for the host's bot check page (branch `claude/cloud-connect-host-check`, not merged)
matters here too. A move from medmanager.stealthit.ca needs the device to reach that host, so the bot check
has to let the app through first.

## 11. Alternatives not chosen

Direct server-to-server calls (old pushes the group to new and both confirm) were considered. They need
each server to reach the other, which fails when either host puts a bot check or firewall in front of
machine traffic, and they need servers to authenticate each other with a shared secret set up beforehand.
The device-relayed form gives the same "both agreed or nothing changed" guarantee without that.

Giving every device a new key as part of every move was also considered, so that a clash could never reach
the new server. Every device would then have to be online and make its new key before the order is signed,
because the order and both servers check each device's key. One e-reader left in a drawer would hold up the
move until it came online. Re-keying only a clashing device keeps the move
working while other devices are offline. A clash is already practically impossible once both clients make a
new key for every group they join, so the extra cost would buy almost nothing.

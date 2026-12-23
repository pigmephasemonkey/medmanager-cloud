# MedManager Cloud Connect — protocol v1

Status: v1 draft, 2026-12-10. Shared by the server (this repo), the MedManager app (C#) and the
KOReader plugin (Lua). The server is a blind mailbox: it never sees plaintext, the group key,
passwords or private keys.

## 1. Encodings

| Thing | Encoding |
| --- | --- |
| Binary in JSON | base64url, no padding (RFC 4648 §5) |
| Public keys (signing and ECDH) | P-256, **SubjectPublicKeyInfo DER**, base64url |
| Signatures | ECDSA P-256 with SHA-256, **DER (RFC 3279 SEQUENCE{r,s})**, base64url. .NET: `DSASignatureFormat.Rfc3279DerSequence` |
| Device id | lowercase hex of the first 16 bytes of SHA-256(signing SPKI DER) — 32 chars |
| Group id | 16 random bytes, lowercase hex — 32 chars |
| Timestamps | integer milliseconds since Unix epoch (UTC) |
| Text | UTF-8, JSON per RFC 8259 |

## 2. Keys

- **Group key `GK`**: 32 random bytes, made by the first device. Never leaves devices except sealed.
  Each `GK` has an integer **epoch** (first = 1). Revocation creates a new `GK` with epoch + 1.
- Sub-keys (HKDF-SHA256, salt = empty, length 32):
  - `K_pkt  = HKDF(GK, info = "mmcc v1 packet")` — AES-256-GCM key for packets.
  - `K_name = HKDF(GK, info = "mmcc v1 device-name")` — device names stored on the server.
  - `K_pic  = HKDF(GK, info = "mmcc v1 picture-id")` — HMAC-SHA256 key for picture ids.
- **Device keys**: each device has a P-256 signing key and a separate P-256 ECDH key. Private
  keys and `GK` are stored outside the MedManager database (OS key store / KOReader settings),
  never inside it, so a copied database can't impersonate a device.
- **Password key** `PK = PBKDF2-HMAC-SHA256(password UTF-8, salt = group salt, iterations, 32)`.
  The group salt (16 random bytes) and the iteration count are stored with the group on the
  server (`kdf`). Default iterations: 600000. No pepper or fixed label.

## 3. Packets

### 3.1 Envelope (what the server stores)

```json
{"h": "<header JSON as a string>", "n": "<nonce b64url, 12 bytes>", "c": "<ciphertext+tag b64url>", "s": "<signature b64url>"}
```

Header (parsed by the server, so it is plain JSON inside the string `h`):

```json
{"v":1,"kind":"changes","group":"<group id>","epoch":1,"sender":"<device id>","seq":17,
 "id":"<packet id: 16 random bytes hex>","to":null,"created":1796900000000}
```

- `kind`: `changes` | `snapshot` | `thumb` | `picture` | `rekey` | `request` (§3.4).
- `to`: `null` = every approved device of the group except the sender; or an array of device ids.
- `seq`: per-sender counter, starts at 1, +1 per packet, never reused.
- `thumb` and `picture` packets also carry `"pic":{"id":"<hex>","part":1,"parts":3}`.

Encryption: AES-256-GCM, key `K_pkt` of the header's epoch (for `rekey`, see §6), random 12-byte
nonce, **AAD = the exact UTF-8 bytes of `h`**, 16-byte tag appended to the ciphertext in `c`.

Signature: ECDSA over `SHA-256` of the bytes `"mmcc v1 packet\n" || h || "\n" || n || "\n" || c`
(where `n` and `c` are the base64url strings as sent), with the sender's signing key. The server
and every receiver verify it.

### 3.2 Plaintext body

`gzip( JSON )`, where the JSON is:

```json
{"schema":14,"changes":[ <change>, ... ]}
```

Change records:

| op | Meaning | Fields |
| --- | --- | --- |
| `set` | Set fields of a row (insert if missing) | `t` table, `k` key (array), `f` object field→value, `h` object field→HLC |
| `del` | Delete a row (tombstone) | `t`, `k`, `hd` HLC of the delete |
| `list` | Replace a whole child list of a parent | `t` child table, `k` parent key, `rows` array of row objects, `hl` HLC |
| `qty` | Quantity operations | `k` [medication id], `ops` array of `{"id","kind":"adjust"|"count","amount","h"}` |
| `resolve` | Answer to an edit-vs-delete conflict | `t`, `k`, `keep` true/false, `h` |

Values: SQLite values as JSON (TEXT → string, INTEGER/REAL → number, NULL → null). BLOB columns
never travel in `changes`: image rows carry `"pic"` (full picture id) and `"thumb"` (thumbnail id)
instead of `data`/`thumb`.

`snapshot` packets have the same body plus `"snapshot":true,"part":n,"parts":m`: a full `set` for every
row plus all lists, split so each part's JSON is at most 1 MB before gzip. Each part is a
self-contained merge; the receiver applies and commits one part at a time, and treats it as a merge,
not a wipe.

A sender splits a large `changes` batch the same way (about 1 MB of JSON per packet, records kept in
order); receivers apply the packets in the order fetched. Pictures waiting to be sent are kept in a
local queue (one row per device and picture), so a send that stops part way goes on where it stopped.

`thumb` and `picture` packets: body is the raw image bytes of one part, at most 512 KiB (no gzip, no
JSON). The id is `hex(HMAC-SHA256(K_pic, whole image bytes))[0:32]`. Thumbnails go first (kind `thumb`),
full pictures after (kind `picture`). A client that doesn't want them (the e-reader, a low-memory
device) skips them with `POST /v1/packets/skip`.

### 3.3 HLC (hybrid logical clock)

String `"%013d-%05d-%s"`: wall-clock ms, counter, device id, e.g.
`"1796900000000-00003-1f2e…"`. Compare as plain strings (ASCII order). On every local event:
`wall = max(now, last.wall)`; counter = `last.counter + 1` if wall unchanged else 0. On receive:
`last = max(last, received)`.

### 3.4 Requests for missing pictures and records

A device that knows it is missing something asks the group for it, and any device that has it sends it.
This covers a picture whose packets never reached it (skipped, expired, or lost with a mailbox), and a
record that its other records point to but that never arrived (kept parked, see below).

A `request` packet goes to everyone (`to: null`), encrypted with `K_pkt` like `changes`. Body:
`gzip( JSON )`:

```json
{"schema":14,"request":{"pictures":[{"id":"<pic id>","kind":"thumb"|"picture"}],
                        "rows":[{"t":"medication"|"condition","k":["<id>"]}]}}
```

At most 200 pictures and 200 rows per packet; the server refuses a `request` packet over 64 KiB.

Asking:
- A thumbnail is missing when an image row has a `thumb_id` and an empty `thumb`; a full picture when it
  has a `pic_id` and an empty `data`. A device that skips full pictures asks only for thumbnails.
- A record is missing when a parked reference or parked row points to a `medication` or `condition` id
  that isn't there. (A record that names another one not here yet doesn't fail its packet: a nullable
  reference is cleared and kept in `sync_parked_ref`, a row that can't exist without it is kept whole in
  `sync_parked_row` or, for a list, as `*list`; both go back once the record arrives.)
- The device keeps what it found missing and when (local table `sync_request`: `kind` `thumb` | `picture` |
  `row`, `ref`, `seen`, `asked`). It asks once an item has been missing for 10 minutes (pictures queued by a
  sender usually arrive by then), then again only after 24 hours, so an item no device has is not asked for
  on every sync. An item that has arrived is dropped from the table.

Answering (devices that send, so not view-only ones):
- A picture: if its bytes are here, queue it for the requester (`to: [requester]`), sent like any queued
  picture (§3.2).
- A record: if it is here, send its full `set` and its child lists (as in a snapshot) in a `changes`
  packet to the requester. Records that aren't here are left out; nothing is sent for them.
- Several devices may answer the same request. That is harmless: a picture part or a `set` applied twice
  changes nothing.

View-only devices may send `request` packets (they are the devices most likely to miss pictures), and
receivers read requests from them. A view-only device doesn't answer requests.

## 4. Merge rules

### 4.1 Synced tables

| Table | Key `k` | Notes |
| --- | --- | --- |
| `drug_family` | `[name]` | `id` is local and never sent |
| `condition_category` | `[name]` | `id` is local and never sent |
| `medication` | `[id]` | `family_id` travels as `"family": <family name>`; `quantity` only through `qty`; `updated_at` not sent |
| `condition` | `[id]` | `category_id` travels as `"category": <category name>`; `updated_at` not sent |
| `refill_request` | `[medication_id]` | |
| `medication_interaction` | `[medication_a, medication_b, source]` | |
| `dismissed_gap` | `[kind, gap_key]` | |
| `meta_registry` | `[key]` | |
| `record_meta` | `[entity_type, entity_id, key]` | |
| `record_tag` | `[entity_type, entity_id, tag]` | |
| `medication_image` | `[medication_id]` | `data`/`thumb` replaced by `"pic"`/`"thumb"` ids (§4.6) |

Child lists (whole list per parent, `k` = `[parent key]`):

| List table | Parent column | Row object |
| --- | --- | --- |
| `medication_use` | `medication_id` | every column except `medication_id` |
| `condition_relation` | `condition_id` | every column except `condition_id` |
| `condition_alias` | `condition_id` | every column except `condition_id` |
| `condition_image` | `condition_id` | every column except `condition_id`, `id`, `data`, `thumb`; plus `"pic"`, `"thumb"` ids (§4.6) |

Not synced: `meta`, `medication_mention` (rebuilt), settings, the `sync_*` tables. A table or column a
receiver doesn't know (newer schema) is ignored.

### 4.2 Field clocks and `set`

- Every synced field of a row has an HLC in `sync_clock(tbl, pk, field)`.
- Receiving `set`: for each field in `f`, apply it only if its `h` is greater than the local field
  HLC (no local HLC = apply). Then store the new HLC and `sent = <new value>` (§5) so it isn't echoed.
- `set` for a row that doesn't exist locally:
  - If `sync_tombstone` has the row and every received `h` ≤ the tombstone HLC: ignore.
  - If `sync_tombstone` has the row and some `h` is greater: restore the row from `sync_tombstone.row`,
    apply the fields, delete the tombstone, and add a `sync_conflict` (edit after delete, §4.4).
  - Otherwise INSERT it with the fields given; a column not given gets its schema default. A sender
    always sends every column of a row the first time it sends that row (outbox `ins`, snapshots), so
    NOT NULL columns are present. If one is still missing, skip that row and set the local resync flag.
- `family` / `category`: look up by name (case-insensitive, as the schema's `NOCASE`); create the
  `drug_family` / `condition_category` row if missing.
- A rename of a family or category is sent as `del` of the old name + `set` of the new one, and the
  sender also sends `"family"` (or `"category"`) for every medication (condition) that uses it.

### 4.3 `del`

- If the row exists and every local field HLC ≤ `hd`: delete it (child lists go with it by
  `ON DELETE CASCADE`), write `sync_tombstone(tbl, pk, hd, row JSON, now)`.
- If some local field HLC > `hd`: don't delete; add `sync_conflict(tbl, pk, hd, <greatest local HLC>)`.
- If the row doesn't exist: write the tombstone anyway (a later older `set` is then ignored).
- Tombstones are the 60-day hidden trash: the app can restore one (that is a local `set` of every
  column with fresh HLCs). Tombstones older than 60 days are deleted.

### 4.4 Edit-vs-delete conflicts and `resolve`

- The app shows each `sync_conflict` row: "<name> was deleted on another device but edited here (or
  the other way round). Keep it?"
- **Keep**: send a `set` of every column with fresh HLCs, then `resolve keep=true`.
  **Delete**: delete locally (normal `del` with a fresh HLC), then `resolve keep=false`.
- Receiving `resolve`: delete the matching local `sync_conflict` row; the data itself arrives as the
  `set`/`del`, and the HLCs settle it (if two people answered at once, the later answer wins).

### 4.5 Quantity

- `medication.quantity` is computed, never edited directly in a synced database:
  `quantity = amount of the latest count (greatest hlc) + sum(amount of adjust ops with hlc > that count's hlc)`;
  with no count op the base is 0.
- Every device inserts ops into `sync_quantity_op` (local: `sent = 0`; received: `sent = 1`, ignored if
  the `id` exists). AFTER INSERT and AFTER DELETE triggers recompute the medication's quantity with that
  formula, **always, also while `sync_applying` is set** (that's what makes out-of-order arrival safe).
- A `count` op is written: when the user types a quantity; when a medication is created (its starting
  quantity); and when sync is first turned on in a database (one per medication).
- Squash before sending, per medication, over the unsent ops (`sent = 0`):
  1. If there is an unsent `count`, drop every unsent op older than the latest unsent count.
  2. Replace the unsent `adjust` ops after it by one `adjust` with their sum, a new `id`, and the greatest
     of their HLCs. Drop it if the sum is 0.
  3. Do this **in the local table too** (delete the old ops, insert the merged one) so every device holds
     the same op set; the triggers recompute the same quantity. Then send the remaining ops and mark them sent.
- Pruning: an op older than 60 days (by its HLC wall time) whose hlc is less than its medication's
  latest count hlc may be deleted. The latest count is never pruned.

### 4.6 Pictures

- Schema 14 adds `pic_id TEXT` and `thumb_id TEXT` to `medication_image` and `condition_image`.
  `pic_id = hex(HMAC-SHA256(K_pic, data))[0:32]`, `thumb_id` likewise over `thumb`. A client fills a
  NULL id before sending the row.
- In a `set` or list row, `"pic"` = `pic_id`, `"thumb"` = `thumb_id` (or null).
- Receiving a row whose picture isn't here yet: store `data = X''` (empty) and `thumb = NULL` and the ids.
  When a `thumb` packet with that id is complete, `UPDATE ... SET thumb = ? WHERE thumb_id = ?`; the
  same for `picture` → `data`. Parts are kept in `sync_picture_part` until all parts have arrived.
  An empty `data` means "not downloaded"; the UI shows the thumbnail or the form picture.

### 4.7 Lists

`list` replaces the whole list of one parent if `hl` > the local list HLC (`sync_clock` with
`field = "*list"`, `tbl` = the list table, `pk` = parent key): `DELETE FROM <list> WHERE <parent> = ?`,
then INSERT each row with the parent column set. If the parent row doesn't exist, ignore it.
`condition_image` rows keep their local `data`/`thumb` when the ids match an existing row of that condition.

### 4.8 Apply order

Inside one transaction per packet (or snapshot part), with `sync_applying` set:
`drug_family`, `condition_category`, `meta_registry`, `medication`, `condition`, then the other
tables, then lists, then `qty`, then `del` in reverse order, then `resolve`. Afterwards rebuild
`medication_mention` as the app normally does.

## 5. Local database (schema 14)

The exact DDL and trigger generator are in the app: `port/MedManager.Core/Sync/SyncSchema.cs` (`Ddl`,
`TriggersSql`). Tables:

```sql
CREATE TABLE sync_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, tbl TEXT NOT NULL, pk TEXT NOT NULL,
  op TEXT NOT NULL CHECK (op IN ('ins','upd','del','list','keep','drop')));
CREATE TABLE sync_clock (tbl TEXT NOT NULL, pk TEXT NOT NULL, field TEXT NOT NULL, hlc TEXT NOT NULL,
  sent, PRIMARY KEY (tbl, pk, field));
CREATE TABLE sync_tombstone (tbl TEXT NOT NULL, pk TEXT NOT NULL, hlc TEXT NOT NULL, row TEXT,
  deleted_at INTEGER NOT NULL, PRIMARY KEY (tbl, pk));
CREATE TABLE sync_quantity_op (id TEXT PRIMARY KEY, medication_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('adjust','count')), amount REAL NOT NULL, hlc TEXT NOT NULL,
  device_id TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sync_conflict (tbl TEXT NOT NULL, pk TEXT NOT NULL, deleted_hlc TEXT NOT NULL,
  edited_hlc TEXT NOT NULL, PRIMARY KEY (tbl, pk));
CREATE TABLE sync_peer (device_id TEXT PRIMARY KEY, snapshot_sent INTEGER);
CREATE TABLE sync_applying (one INTEGER PRIMARY KEY CHECK (one = 1));
CREATE TABLE sync_hlc (one INTEGER PRIMARY KEY CHECK (one = 1), wall INTEGER NOT NULL, counter INTEGER NOT NULL);
CREATE TABLE sync_quantity_mode (one INTEGER PRIMARY KEY CHECK (one = 1), kind TEXT NOT NULL CHECK (kind IN ('adjust','count')));
CREATE TABLE sync_picture_part (id TEXT NOT NULL, kind TEXT NOT NULL, part INTEGER NOT NULL,
  parts INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (id, kind, part));
CREATE TABLE sync_picture_sent (id TEXT NOT NULL, kind TEXT NOT NULL, PRIMARY KEY (id, kind));
-- plus: ALTER TABLE medication_image / condition_image ADD COLUMN pic_id TEXT, thumb_id TEXT
```

- `pk` is the JSON array of the key values as SQLite's `json_array()` writes them, e.g. `["gabapentin300"]`.
- `sync_clock.sent` has no declared type on purpose: it holds the value last sent or received for that
  field, and "changed" means `current IS NOT sent` (SQLite's comparison). No hashing.
- `sync_hlc` is the device's clock (§3.3). Triggers tick it and stamp `sync_clock.hlc` at edit time;
  the receiver moves it past every HLC it applies.
- Triggers (created only by the app's migration; other clients never create them) fire only when
  `meta.sync_local_device_id` is set and `sync_applying` is empty. Per synced row table:
  INSERT → clocks for every field + outbox `ins` (medication: also a `count` op of its quantity);
  UPDATE → clocks for the changed fields + outbox `upd` (`quantity`, `updated_at` ignored); a changed key
  → tombstone + `del` of the old key and `ins` of the new; DELETE → tombstone (row JSON) + outbox `del`.
  Lists: any change → the parent's `*list` clock + outbox `list`.
- Quantity: an UPDATE of `medication.quantity` to a value other than the computed one inserts an op:
  `count` (the new value) if `sync_quantity_mode` holds `count`, else `adjust` (new − computed). A client
  writing a typed number inserts `(1,'count')` into `sync_quantity_mode` before its UPDATE and deletes it
  after, in the same transaction. The op triggers then recompute (§4.5).
- Sending (`SyncEngine.CollectChanges`): fill missing picture ids; squash quantity ops (§4.5); group the
  outbox by (tbl, pk); for a row that exists send every field if the group has `ins`, else the fields whose
  value `IS NOT` `sent`, each with its `sync_clock.hlc`; a row that's gone sends `del` with its tombstone's
  HLC; a list sends the parent's whole list with its `*list` HLC; `keep`/`drop` send `resolve`. Then every
  unsent quantity op. After the server took the packet: set `sent`, delete those outbox rows, mark the
  ops sent.
- The receiver inserts the single row into `sync_applying` inside its apply transaction (with
  `PRAGMA defer_foreign_keys = ON`) and deletes it before commit.
- Sync-enabled test: `meta.schema_version >= 14` AND `meta.sync_local_device_id` equals the
  device id kept in the client's own settings (outside the database).
- Turning sync on (`SyncEngine.Enable`): the first device of a group stamps every field with a fresh HLC
  and `sent` = its value; a joining device stamps `0000000000000-00000-<device>` (so the group's data
  wins), leaves `sent` empty and queues every row, so rows only it has reach the group. Each medication
  gets one `count` op of its quantity.

## 6. Pairing, approval, rekey

1. Approver (authenticated, not view-only): `POST /v1/pairing` with `{"code_hash": hex(SHA-256(code)),
   "view_only": false}`. The code is 8 characters from `23456789ABCDEFGHJKMNPQRSTUVWXYZ`, shown to the
   user; it expires in 10 minutes.
2. New device: `POST /v1/pairing/join` (signed request, §7.2) with `{"code_hash", "device":{"id","sign_pub","dh_pub"}}`.
   Response: `{"pairing":"<id>","group","approver":{"id","sign_pub","dh_pub"},"kdf":{...},"view_only"}`.
3. Both show the verification code: `SAS = (big-endian uint32 of the first 4 bytes of
   SHA-256("mmcc v1 sas" || approver sign SPKI || approver dh SPKI || new sign SPKI || new dh SPKI)) mod 1000000`,
   zero-padded to 6 digits.
4. Approver polls `GET /v1/pairing/{id}`; after the user confirms the codes match, it computes
   `Z = ECDH(approver dh, new dh)`, `K_wrap = HKDF(Z || PK, salt = pairing id bytes (hex-decoded),
   info = "mmcc v1 pair")` and seals the JSON `{"gk": b64url, "epoch": n}` (not gzipped) with AES-256-GCM (AAD = pairing id
   ASCII). It sends `POST /v1/pairing/{id}/approve` with `{"wrapped":{"n","c"}, "approval": sig}`, where
   `approval` signs `"mmcc v1 approve\n" + group + "\n" + new device id + "\n" + (view_only ? "1" : "0")`.
5. The new device authenticates (§7.1) and reads `GET /v1/pairing/{id}` → `wrapped`, computes the
   same `K_wrap` with the password, opens `GK`. Wrong password = the tag check fails; ask again.
6. Approval sets the new device's `needs_resync`. Any writer that sees `needs_resync` on another device in
   `GET /v1/devices` sends it a full `snapshot` (all parts, `to` = that device) once per epoch, then its
   thumbnails. The new device applies every part and calls `POST /v1/devices/self/resynced`. A device told
   `"resync":true` by `GET /v1/packets` (packets expired) has the same flag and gets a snapshot the same way.
   The server stamps `resync_since` (ms) whenever it sets the flag. A sender skips a device it sent a
   snapshot to in the last hour, unless `resync_since` is later than that send.
   Who sends (servers with `"device_kind":true` in `GET /v1/server`): each device reports what it is with
   `PUT /v1/devices/self/kind` when its row's `kind`/`holds_all` differ (C# desktop and PowerShell app `desktop`,
   Android `android64`/`android32` by process bitness, KOReader `ereader`; `holds_all` = it has every record and
   full picture: not waiting for its first full copy, not skipping pictures; a 404 means an older server: stop
   asking it). For each device T waiting for a full copy, the candidates are the approved, trusted, not view-only devices
   other than T seen in the last 15 minutes (`last_seen`; the deciding device counts itself as seen now). Rank =
   kind (`desktop` 0, `android64` 1, `other` or none 2, `android32` 3, `ereader` 4), + 10 when `holds_all` is
   false; ties by lower device id. A device at position p (0 = best) sends T's copy once
   `now - resync_since` ≥ p × 10 minutes (`resync_since` null counts as 0), within the hourly limit above. So the
   best online device sends at once, the next only if T still waits 10 minutes later. A move carries no `kind`:
   devices report again on the new server.

Rekey (after a revoke): a non-view-only device makes a new `GK`, calls `POST /v1/groups/epoch`, and
sends one `rekey` packet per remaining device (`to` = that device). Its `c` is sealed with
`HKDF(ECDH(sender dh, recipient dh), salt = packet id bytes, info = "mmcc v1 rekey")` instead of `K_pkt`.
The rekey plaintext is the JSON `{"gk": b64url, "epoch": n}`, not gzipped. Header `epoch` = the new epoch.

**Signed key-exchange keys (`dh_sig`)** (servers with `"dh_sig":true` in `GET /v1/server`, December 2026; required
by apps from the strict-mode release on, see the client rules below):

- `dh_sig` = ECDSA P-256 SHA-256 signature (DER, base64url, §1) by the device's own signing key over the UTF-8 text
  `"mmcc v1 dh-key\n" + group + "\n" + device id + "\n" + dh_pub`, where `dh_pub` is the base64url SPKI string exactly
  as on the wire. The signing key is already bound to the id (§1) and to the group by the approval chain (§11.2), so
  this binds `dh_pub` to the device. Test vector: `testvectors/held-v2.json` (`dh_sig`; ECDSA is randomized, so verify
  it: a fresh signature differs).
- Where it travels: optional `dh_sig` in the `device` object of `POST /v1/groups` and `POST /v1/pairing/join`, optional in
  `POST /v1/devices/rotate` (made by the NEW key over the NEW id and the new `dh_pub`), and
  `PUT /v1/devices/self/dh-sig {"dh_sig"}` for a device that has none yet (§7.3). Servers verify every one they are
  given against the device's own `sign_pub`, `dh_pub` and group and answer `400 bad_signature` when it fails (a
  malformed value is `400 bad_field`); the PUT writes nothing when the value is unchanged and answers
  `409 group_moving` during a move's freeze. Every row of `GET /v1/devices` carries `dh_sig` (null when missing,
  retired rows too), so the list's `rev` changes when one is added. A move order lists it (§11.2), and servers keep it
  through `prepare-in`, `revert-out` and retired rows. Servers still take rows without one (a device that joined
  but hasn't sent it yet); refusing such devices is the clients' job.
- Clients: make `dh_sig` at group creation, join and rotation; when the own row's `dh_sig` is null, send the PUT.
  A joining device learns the group id only from the join's answer, so it usually sends its `dh_sig` with the PUT
  right after approval (the `device` object of the join may carry one when the device already knows the group).
  Check every listed device's `dh_sig`: an approved device (other than this one) without a valid `dh_sig` is untrusted
  ("its key-exchange key isn't signed by it"): no rekey is sealed to it, no full copy is sent to it, and its packets
  are refused. The one grace: while a device that just joined has no `dh_sig` yet, its packets are held (not dropped)
  for up to 24 hours, so they apply once its `dh_sig` is in; it gets no rekey or full copy before then. (An earlier
  draft accepted a missing `dh_sig` until a per-group "enforce mode" turned on; that phase is dropped: strict always.)
- Rekeys and full-copy rekeys are sealed only to devices whose `dh_pub` passed these checks.
- A server whose `GET /v1/server` lacks `"dh_sig":true` or `"move_pwp2":true` (§11.1) is an older MedManager Cloud:
  apps refuse it for sync, join, group creation and as a move target, with the message "This server runs an older
  MedManager Cloud. Update it to the newest release to use it."

## 7. HTTP API (JSON over HTTPS)

Base URL: `https://medmanager.stealthit.ca/v1/`. Errors: HTTP status + `{"error":"code","message":"…"}`.

### 7.1 Auth

- `POST /v1/auth/challenge` `{"device"}` → `{"challenge": b64url(32 bytes), "expires"}` (2 minutes, single use).
- `POST /v1/auth/token` `{"device","challenge","sig"}` with `sig` over `"mmcc v1 auth\n" + challenge + "\n" + device`
  → `{"token","expires"}` (12 hours; servers before December 2026 gave 1 hour). Then `Authorization: Bearer <token>`.
  Only approved devices get tokens. Clients keep a token until shortly before `expires` and sign in again then;
  revoking a device (or moving its group) ends its tokens at once.

### 7.2 Signed requests (before a device has a token)

Body `{"p": "<payload JSON string>", "s": sig}`, `s` over `"mmcc v1 req\n" + path + "\n" + p`, made with the
signing key whose SPKI is inside the payload. The payload includes `"ts"` (ms); the server rejects ±5 minutes.

### 7.3 Endpoints

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/groups` | signed | Create group: `{"group","kdf":{"alg":"pbkdf2-sha256","iter","salt"},"device":{"id","sign_pub","dh_pub","name","dh_sig"?},"ts"}` (`dh_sig`: §6, servers with `"dh_sig":true`) |
| `GET /v1/groups/self` | token | `{"group","epoch","kdf"}` |
| `POST /v1/groups/epoch` | token | `{"epoch"}` (must be current + 1) |
| `POST /v1/pairing` | token | Start pairing (§6) |
| `POST /v1/pairing/join` | signed | Join with a code (§6 step 2; the `device` object may carry `dh_sig`, §6) |
| `GET /v1/pairing/{id}` | token | Read state (approver; new device after approval) |
| `POST /v1/pairing/{id}/status` | signed | New device before approval: `{"status":"pending"\|"approved"\|"cancelled"\|"expired"}` |
| `POST /v1/pairing/{id}/approve` | token | Approve |
| `POST /v1/pairing/{id}/cancel` | token | Cancel |
| `GET /v1/devices` | token | `{"devices":[{"id","sign_pub","dh_pub","name","status","view_only","approved_by","approval","replaced_by","needs_resync","resync_since","created","last_seen","kind","holds_all","dh_sig"}],"self","rev"}`; `rev`: see below. `kind` (string) and `holds_all` (bool) are what the device last reported, null before that and on retired rows (servers with `"device_kind":true`). `dh_sig` (§6): the device's signature over its key-exchange key, null when missing (servers with `"dh_sig":true`) |
| `PUT /v1/devices/self` | token | `{"name"}` (name = b64url(nonce ‖ AES-GCM(`K_name`, UTF-8 name, AAD = device id ASCII))) |
| `POST /v1/devices/{id}/revoke` | token | Revoke (not view-only devices only). Only an `approved` or `pending` device: a `rotated` or `revoked` row answers `409 not_revocable` (a rotated row stays, since it approved its successor's key) |
| `POST /v1/admin/purge` | cron key (`X-Cron-Key` header) | Operator tool: `{"group_prefix","resync":"joined"\|"all"\|"none"}` deletes the group's packets and deliveries, keeps group and devices, stamps `needs_resync`/`resync_since` |
| `POST /v1/packets` | token | Upload one envelope (max 5 MB; a `request` at most 64 KiB, and the only kind a view-only device may upload). Send it with `Content-Type: application/octet-stream`: the host's firewall answers 413 to an `application/json` body over 1 MB |
| `GET /v1/packets?kinds=changes,snapshot,rekey,thumb,picture,request&limit=50` | token | Oldest first: `{"packets":[{"pid", "env"}],"more":bool,"resync":bool}` |
| `GET /v1/packets?kinds=…&peek=1` | token | No envelopes: `{"packets":[],"more":bool,"resync":bool,"devices_rev"}`; `more` is true when any packet of those kinds waits for this device. See below |
| `POST /v1/packets/ack` | token | `{"pids":[...]}` |
| `POST /v1/packets/skip` | token | `{"kinds":["picture","thumb"]}`: ack every waiting packet of those kinds without downloading |
| `POST /v1/devices/self/resynced` | token | Clear the resync flag after applying a snapshot |
| `PUT /v1/devices/self/kind` | token | Any approved device, view-only too: `{"kind":"desktop"\|"android64"\|"android32"\|"ereader"\|"other","holds_all":bool}` → `{"ok":true}`; anything else 400 `bad_field`. Who sends a full copy: §6 step 6 |
| `PUT /v1/devices/self/dh-sig` | token | Any approved device, view-only too: `{"dh_sig"}` → `{"ok":true}`; checked against the row's `sign_pub`, `dh_pub` and group (`400 bad_signature`), malformed `400 bad_field`, no write when unchanged, `409 group_moving` during a freeze. §6, servers with `"dh_sig":true` (an older server answers 404) |
| `PUT /v1/backup` | token | `{"token_hash", "blob"}` (recovery backup) |
| `POST /v1/backup/fetch` | none (rate limited) | `{"group","token"}` → `{"blob","kdf"}` |
| `DELETE /v1/backup` | token | Remove backup |

Moving a group to another server and changing a device's key: §11.

**Peek and device list rev** (servers from December 2026; older clients don't use them and see no change):

- `rev` (in `GET /v1/devices`) and `devices_rev` (in a peek answer) are the same string: the lowercase hex
  SHA-256 of the JSON of the device list exactly as `GET /v1/devices` returns it to this device (with this
  device's own `rotate` field when present), with every `last_seen` removed. It changes whenever anything in the
  list a client shows or checks changes (pairing, approval, rename, revoke, key change, resync flag, reported kind), and not when
  only `last_seen` does. Each server computes it its own way: compare it only with the last value from the same
  server address.
- `peek=1` (also `peek=true`) answers whether anything of `kinds` waits, without sending envelopes (`limit` is
  ignored). An old server ignores `peek` and answers a normal fetch, with no `devices_rev`: a client that gets an
  answer without `devices_rev` handles any packets in it as usual (and acks them) and uses the full fetch round
  with that server.
- An idle sync is then one request: peek with every kind the device takes; read `/v1/devices` only when
  `devices_rev` differs from the cached rev (or nothing is cached); run the fetch phases only when `more` or
  `resync` is true.

`pairing/join` without a matching code: 404. 5 failed joins per IP per 10 minutes → 429. Every join counts before
the code is looked up and a successful join gives its try back, so past the limit a right code is refused too (servers
from December 2026).

**Limits** (servers from December 2026; all answers older clients already handle as errors):

- Per-address limits count an IPv6 address by its /64.
- `POST /v1/auth/challenge`: 30 a minute per device and address, counted only for an approved device (an unknown id
  answers 403 `not_approved` and is not counted).
- `POST /v1/pairing`: 20 an hour per device → 429 `rate_limited`.
- Server-wide: a server holds at most a configured number of groups (default 200) and of stored packet bytes (default
  5 GB). Past either, `POST /v1/groups` and `POST /v1/move/prepare-in` (a new group) answer `507 server_full`; past the
  bytes, `POST /v1/packets` too. A group's own quota (500 MB) is still `507 quota`.
- A request body over 6 MB is refused before it is read: `413 too_large`.
- `GET /v1/packets` may stop early with `"more": true` (PHP: at most 8 MB of envelopes, at least one; Workers: at
  most 20 envelopes over 128 KiB); a client fetches again while `more` is true.

## 8. Server retention

A packet is deleted once every recipient has acked it, or after 60 days. A device with no fetch for
60 days is told `{"resync":true}` and must get a snapshot. Hourly cron removes expired challenges,
tokens, pairings and packets, pending devices whose pairing is no longer open, and packets no device waits for. A
packet whose stored body is lost (Workers: its R2 object) is dropped, and the devices that waited for it are told
`resync` as for an expired packet.

## 9. Recovery backup

`R` = 16 random bytes (recovery key), shown as a QR code containing
`mmcc1:<group>:<base32 R>` and printed underneath. Backup key `K_bk = HKDF(PK || R, salt = group id
bytes, info = "mmcc v1 backup")`; `blob = b64url(nonce || AES-GCM(K_bk, {"gk","epoch"}, AAD = group))`.
`token = b64url(HKDF(R, salt = empty, info = "mmcc v1 backup-token", 32 bytes))`, server stores `SHA-256(token)`. The server
additionally encrypts `blob` at rest with its own key from its config file.

## 10. Client roles and threat notes

- Every client can join, send and receive. Creating a group, approving, revoking and rekeying are
  optional per client: the KOReader plugin v1 only joins (it still receives `rekey` packets).
- View-only devices: the server refuses their `changes`/`snapshot`/`thumb`/`picture`/`rekey` uploads,
  and receivers ignore any change signed by a device whose approval says view-only. They may send
  `request` packets (§3.4), which carry no changes.
- Device keys and `GK` live in each client's own storage. On the KOReader plugin that is KOReader's
  settings file, which is plaintext on the e-reader: anyone with the e-reader in hand can read the
  group key. The e-reader's own lock/encryption is the only protection there. Revoke a lost e-reader
  from another device (this rotates `GK`).
- The server sees metadata: group size, packet sizes and times, IP addresses.

## 11. Moving a group to another server

Full design and reasoning: `docs/server-move-design.md`. This section is the wire reference.

### 11.1 Server key

Each server that takes part has a P-256 key `MOVE_KEY` (PHP `move_key`, base64url PKCS#8 DER) and knows
its own address `public_url` (Workers `PUBLIC_URL`). `GET /v1/server` (no auth) →
`{"version","url","sign_pub","move":true}`; without both values `{"sign_pub":null,"move":false}`, and
every `/v1/move/*` endpoint answers `501 move_unsupported`.
`"device_kind":true` (always, on servers that have it) says the server takes `PUT /v1/devices/self/kind` (§7.3).
`"dh_sig":true` says the server keeps and checks `dh_sig` (§6) and takes `PUT /v1/devices/self/dh-sig`;
`"move_pwp2":true` says it takes move orders with `pwp2` and refuses `pwp` (§11.2). Both always, on servers that have
them; apps refuse a server without both (§6).
The answer may also carry `"release"`, the server software release (e.g. `"2026.1220.1"`, the repository's
`VERSION` file, numbered by date like the app since 2026.1220.1; earlier `"1.0.0"`); it is informational, and clients
don't need it.

### 11.2 Order and receipts

Order (exact JSON string `o`): `{"v":1,"type":"move","group","epoch","kdf","from":{"url","sign_pub"},
"to":{"url","sign_pub"},"devices":[...],"by","created","expires","nonce"}`. `devices` holds every
approved, revoked and rotated device as `GET /v1/devices` lists them on the old server (fields id,
sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created).
`expires` ≤ `created` + 15 minutes. `H` = lowercase hex SHA-256 of `o`.

Wire form: `{"o","s","gkp","pwp2"}`; `s` by `by` over `"mmcc v1 move-order\n" + o`;
`gkp = b64url(HMAC-SHA256(HKDF(GK, info "mmcc v1 move-gk"), ASCII H))` (HKDF-SHA256, salt empty, 32 bytes) and
`pwp2 = b64url(HMAC-SHA256(HKDF-SHA256(ikm = PK || GK, salt empty, info "mmcc v2 move-pw", 32), ASCII H))`, with `GK`
the group key of the order's `epoch`. Servers store the proofs; devices check them, and neither proof lets a server
test password guesses, since servers never have `GK`. Test vector: GK = bytes 01..20, PK = bytes a0..bf,
H = `6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b` →
gkp `a7QDN6v8X4TzdtiurUnAaICYQXJhUH0qRMoSzRBIYtg`, pwp2 `QfPPjjkn0xz-wQaUXR4RG5W24wgNHm9aAvKxw5xvLkk`
(`testvectors/held-v2.json`, `pwp2`).

- Servers: `pwp2` is required (`400 bad_field`). An order that carries a non-null `pwp` is refused (`400 bad_field`,
  "pwp is no longer accepted"); `"pwp": null` counts as absent. `POST /v1/move/lookup` returns `pwp2` and never `pwp`.
- Making an order: always `pwp2`, never `pwp`.
- Checking an order: `pwp2` is required and must verify. A device that lacks the group key of the order's `epoch`
  can't check it, so it refuses the move (pair it again on the new server).

**Removed: the first password proof `pwp`.** Until December 2026 orders carried
`pwp = b64url(HMAC-SHA256(HKDF(PK, info "mmcc v1 move-pw"), ASCII H))` (vector above: `yfPVG-cTSoZ3jI-7OYStzjCbDKDIR6vLoKy-JqZC4uA`,
`pwp_v1` in `held-v2.json`). It depended only on the password, so whoever held a server's database could test password
guesses offline. Servers refuse it now, and migration `006_clear_pwp` cleared every stored value (the `moves.pwp`
column stays, always `''`, for the previous release). Apps from before `pwp2` can't move a group any more.

**`dh_sig` in the order's `devices`**: apps list it in each entry as `GET /v1/devices` lists it (null when
missing); servers also take entries without the field. `prepare-in` checks every non-null `dh_sig` against that entry's
`sign_pub`, `dh_pub`, id and the order's group (`400 bad_chain`); `prepare-out` compares an entry's `dh_sig` with the
old server's row only when the entry has the field (`409 order_mismatch` if they differ); the new server keeps it on
the device rows and retired rows it makes. An order without `dh_sig` fields is still taken; each device
then sends its `dh_sig` again on the new server (§6, the PUT) before the others trust it.

Receipt `{"r","s"}`: `r` = `{"v":1,"order":H,"group","server","phase","at",...}`, `s` by the server's
move key over `"mmcc v1 move-receipt\n" + r`, checked against the key named in the order. Phases:
`prepared-in`, `prepared-out`, `committed-out` (+ `resync` device ids, `backup` `{"token_hash","blob"}`
or null), `activated-in`, `abandoned-in`, `reverted-out` (+ `resync`).

Approval chain (servers at prepare-in, clients every round): exactly one device with `approved_by` null;
every other `approval` verifies under its approver's key from the same list; the approver is a writer, or
the device's own predecessor (`rotated`, `replaced_by` = this id, same view-only flag).

### 11.3 Endpoints

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /v1/server` | none | Server key and address (§11.1) |
| `POST /v1/move/prepare-in` | none (10 per IP per hour) | New server: wire form → `prepared-in`. Group held as `importing` |
| `POST /v1/move/prepare-out` | token, writer, `by` | Old server: wire form → `prepared-out`. Freezes the group for the order's window |
| `POST /v1/move/commit-out` | token, writer (a repeat needs no token) | `{"order":H,"peer":<prepared-in>}` → `committed-out`. Old server drops the group, keeps the move record 180 days |
| `POST /v1/move/abort-out` | token, writer | `{"order":H}` before the commit: unfreeze |
| `POST /v1/move/activate-in` | none | `{"order":H,"peer":<committed-out>}` → `activated-in`; no expiry check |
| `POST /v1/move/abandon-in` | none | `{"order":H,"s"}`, `s` by a writer in the order over `"mmcc v1 move-abandon\n" + H` → `abandoned-in` |
| `POST /v1/move/revert-out` | signed (§7.2), writer in the order | `{"order":H,"peer":<abandoned-in>}` → `reverted-out`; group back, every device needs a snapshot |
| `POST /v1/move/lookup` | signed, device in the order (10 per IP per 10 min) | `{"group"}` → `{"o","s","gkp","pwp2","committed"}` (never `pwp`, §11.2; `pwp2` null for an order made before it) |
| `POST /v1/devices/{id}/rotate-request` | token, writer | `{"created","s"}`, `s` over `"mmcc v1 rotate-request\n" + group + "\n" + id + "\n" + created` (≤ 7 days old) |
| `POST /v1/devices/rotate` | token of the old key | `{"sign_pub","dh_pub","name","approval","proof","dh_sig"?}` → `{"ok","device"}`; `dh_sig` by the new key over the new id (§6) |

Every move endpoint is keyed by `H`, so a repeat returns the stored receipt. While the 15-minute freeze
lasts, uploads, pairing, approve, revoke, epoch change, backup changes and rotation answer
`409 group_moving`; fetch and ack keep working. Any request after `expires` ends the freeze.
After the commit, `POST /v1/auth/challenge` for a device in the order answers `410 group_moved`.
`POST /v1/move/prepare-in` for a group the new server doesn't hold yet answers `507 server_full` when that server is
at its group or storage limit (§7.3, Limits).

Other errors: `wrong_server`, `wrong_sender`, `wrong_group`, `bad_order`, `bad_chain`, `not_writer`,
`bad_receipt`, `order_mismatch`, `move_expired`, `move_in_progress`, `move_committed`,
`move_activated`, `group_exists`, `group_not_active`, `no_move`, and `409 device_exists` with
`"clashes":[{"id","reason"}]` when an approved device id is already on the new server.

Rotation: `approval` by the old key over the normal approve text for the new id with the same view-only
flag; `proof` by the new key over `"mmcc v1 rotate\n" + group + "\n" + old id + "\n" + new id`; `name`
re-sealed for the new id (its AAD is the device id). The old row becomes `rotated` with `replaced_by`,
its undelivered packets move to the new id, and its tokens end. A pending request reaches the device as
`"rotate":{"by","created","s"}` in its `auth/token` answer and on its own `GET /v1/devices` row. If the
answer to `rotate` is lost, the device signs in with the new key: success means the rotation happened.

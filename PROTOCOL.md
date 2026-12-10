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

- `kind`: `changes` | `snapshot` | `thumb` | `picture` | `rekey`.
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

`thumb` and `picture` packets: body is the raw image bytes of one part, at most 1 MB (no gzip, no
JSON). The id is `hex(HMAC-SHA256(K_pic, whole image bytes))[0:32]`. Thumbnails go first (kind `thumb`),
full pictures after (kind `picture`). A client that doesn't want them (the e-reader, a low-memory
device) skips them with `POST /v1/packets/skip`.

### 3.3 HLC (hybrid logical clock)

String `"%013d-%05d-%s"`: wall-clock ms, counter, device id, e.g.
`"1796900000000-00003-1f2e…"`. Compare as plain strings (ASCII order). On every local event:
`wall = max(now, last.wall)`; counter = `last.counter + 1` if wall unchanged else 0. On receive:
`last = max(last, received)`.

## 4. Merge rules

- `set`: per field, keep the value with the greater HLC (stored per field in `sync_clock`).
- `del` vs `set`: if every field HLC of the row ≤ `hd`, delete. If any edit HLC > `hd`, mark the
  row as a conflict (`sync_conflict`), keep it visible; the first `resolve` wins.
- `list`: whole list, greater `hl` wins.
- `qty`: quantity = latest `count` (by HLC) + sum of `adjust` with HLC greater than that count.
  Ops are idempotent by `id`.
- Synced tables and keys: `drug_family [name]`, `condition_category [name]`, `medication [id]`,
  `condition [id]`, `refill_request [medication_id]`, `medication_interaction [medication_a,medication_b,source]`,
  `dismissed_gap [kind,gap_key]`, `meta_registry [key]`, `record_meta [entity_type,entity_id,key]`,
  `record_tag [entity_type,entity_id,tag]`, `medication_image [medication_id]` (thumbnail inline, full via picture).
  Lists: `medication_use` (parent medication), `condition_relation` (parent condition),
  `condition_alias` (parent condition), `condition_image` (parent condition; thumbnail inline, full via picture).
  Integer foreign keys travel as names: `medication.family_id` → `"family": name`,
  `condition.category_id` → `"category": name`.
- Not synced: `meta`, `medication_mention` (rebuilt), settings, the `sync_*` tables.

## 5. Local database (schema 14)

```sql
CREATE TABLE sync_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, tbl TEXT NOT NULL, pk TEXT NOT NULL,
  op TEXT NOT NULL CHECK (op IN ('ins','upd','del','list')), fields TEXT, at INTEGER NOT NULL);
CREATE TABLE sync_clock (tbl TEXT NOT NULL, pk TEXT NOT NULL, field TEXT NOT NULL, hlc TEXT NOT NULL,
  hash TEXT, PRIMARY KEY (tbl, pk, field));
CREATE TABLE sync_tombstone (tbl TEXT NOT NULL, pk TEXT NOT NULL, hlc TEXT NOT NULL, row TEXT,
  deleted_at INTEGER NOT NULL, PRIMARY KEY (tbl, pk));
CREATE TABLE sync_quantity_op (id TEXT PRIMARY KEY, medication_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('adjust','count')), amount REAL NOT NULL, hlc TEXT NOT NULL,
  device_id TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sync_conflict (tbl TEXT NOT NULL, pk TEXT NOT NULL, deleted_hlc TEXT NOT NULL,
  edited_hlc TEXT NOT NULL, PRIMARY KEY (tbl, pk));
CREATE TABLE sync_peer (device_id TEXT PRIMARY KEY, last_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sync_applying (one INTEGER PRIMARY KEY CHECK (one = 1));
```

- `pk` is the JSON array of the key values, e.g. `["gabapentin300"]`.
- Triggers on every synced table write `sync_outbox` rows (`fields` = JSON array of changed column
  names for `upd`), but only when `meta.sync_local_device_id` is set and `sync_applying` is empty.
  The receiver inserts the single row into `sync_applying` inside its apply transaction and deletes
  it before commit. Triggers are created by the app's migration; other clients never create them.
- Quantity: clients never UPDATE `medication.quantity` directly in a synced database. They insert
  into `sync_quantity_op`; an AFTER INSERT trigger applies it to `medication.quantity` and
  `updated_at`. The general trigger ignores the `quantity` column.
- Sync-enabled test: `meta.schema_version >= 14` AND `meta.sync_local_device_id` equals the
  device id kept in the client's own settings (outside the database).
- Squashing before sending: collapse outbox rows per (tbl, pk); send only fields whose current
  value hash differs from `sync_clock.hash`; sum `adjust` ops per medication since the last send,
  dropping a net 0.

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
   info = "mmcc v1 pair")` and seals `{"gk": b64url, "epoch": n}` with AES-256-GCM (AAD = pairing id
   ASCII). It sends `POST /v1/pairing/{id}/approve` with `{"wrapped":{"n","c"}, "approval": sig}`, where
   `approval` signs `"mmcc v1 approve\n" + group + "\n" + new device id + "\n" + (view_only ? "1" : "0")`.
5. The new device authenticates (§7.1) and reads `GET /v1/pairing/{id}` → `wrapped`, computes the
   same `K_wrap` with the password, opens `GK`. Wrong password = the tag check fails; ask again.
6. The approver then sends a `snapshot` packet `to` the new device.

Rekey (after a revoke): a non-view-only device makes a new `GK`, calls `POST /v1/groups/epoch`, and
sends one `rekey` packet per remaining device (`to` = that device). Its `c` is sealed with
`HKDF(ECDH(sender dh, recipient dh), salt = packet id bytes, info = "mmcc v1 rekey")` instead of `K_pkt`.

## 7. HTTP API (JSON over HTTPS)

Base URL: `https://medmanager.stealthit.ca/v1/`. Errors: HTTP status + `{"error":"code","message":"…"}`.

### 7.1 Auth

- `POST /v1/auth/challenge` `{"device"}` → `{"challenge": b64url(32 bytes), "expires"}` (2 minutes, single use).
- `POST /v1/auth/token` `{"device","challenge","sig"}` with `sig` over `"mmcc v1 auth\n" + challenge + "\n" + device`
  → `{"token","expires"}` (1 hour). Then `Authorization: Bearer <token>`. Only approved devices get tokens.

### 7.2 Signed requests (before a device has a token)

Body `{"p": "<payload JSON string>", "s": sig}`, `s` over `"mmcc v1 req\n" + path + "\n" + p`, made with the
signing key whose SPKI is inside the payload. The payload includes `"ts"` (ms); the server rejects ±5 minutes.

### 7.3 Endpoints

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/groups` | signed | Create group: `{"group","kdf":{"alg":"pbkdf2-sha256","iter","salt"},"device":{"id","sign_pub","dh_pub","name"},"ts"}` |
| `GET /v1/groups/self` | token | `{"group","epoch","kdf"}` |
| `POST /v1/groups/epoch` | token | `{"epoch"}` (must be current + 1) |
| `POST /v1/pairing` | token | Start pairing (§6) |
| `POST /v1/pairing/join` | signed | Join with a code |
| `GET /v1/pairing/{id}` | token | Read state (approver; new device after approval) |
| `POST /v1/pairing/{id}/status` | signed | New device before approval: `{"status":"pending"\|"approved"\|"cancelled"\|"expired"}` |
| `POST /v1/pairing/{id}/approve` | token | Approve |
| `POST /v1/pairing/{id}/cancel` | token | Cancel |
| `GET /v1/devices` | token | `[{"id","sign_pub","dh_pub","name","status","view_only","approved_by","approval","created","last_seen"}]` |
| `PUT /v1/devices/self` | token | `{"name"}` (name = sealed with `K_name`, b64url of nonce‖ct) |
| `POST /v1/devices/{id}/revoke` | token | Revoke (not view-only devices only) |
| `POST /v1/packets` | token | Upload one envelope (max 5 MB) |
| `GET /v1/packets?kinds=changes,snapshot,rekey,thumb,picture&limit=50` | token | Oldest first: `{"packets":[{"pid", "env"}],"more":bool}` |
| `POST /v1/packets/ack` | token | `{"pids":[...]}` |
| `POST /v1/packets/skip` | token | `{"kinds":["picture","thumb"]}`: ack every waiting packet of those kinds without downloading |
| `POST /v1/devices/self/resynced` | token | Clear the resync flag after applying a snapshot |
| `PUT /v1/backup` | token | `{"token_hash", "blob"}` (recovery backup) |
| `POST /v1/backup/fetch` | none (rate limited) | `{"group","token"}` → `{"blob","kdf"}` |
| `DELETE /v1/backup` | token | Remove backup |

`pairing/join` without a matching code: 404. 5 failed joins per IP per 10 minutes → 429.

## 8. Server retention

A packet is deleted once every recipient has acked it, or after 60 days. A device with no fetch for
60 days is told `{"resync":true}` and must get a snapshot. Hourly cron removes expired challenges,
tokens, pairings and packets.

## 9. Recovery backup

`R` = 16 random bytes (recovery key), shown as a QR code containing
`mmcc1:<group>:<base32 R>` and printed underneath. Backup key `K_bk = HKDF(PK || R, salt = group id
bytes, info = "mmcc v1 backup")`; `blob = b64url(nonce || AES-GCM(K_bk, {"gk","epoch"}, AAD = group))`.
`token = b64url(HKDF(R, info = "mmcc v1 backup-token"))`, server stores `SHA-256(token)`. The server
additionally encrypts `blob` at rest with its own key from its config file.

## 10. Client roles and threat notes

- Every client can join, send and receive. Creating a group, approving, revoking and rekeying are
  optional per client: the KOReader plugin v1 only joins (it still receives `rekey` packets).
- View-only devices: the server refuses their `changes`/`snapshot`/`thumb`/`picture`/`rekey` uploads,
  and receivers ignore any change signed by a device whose approval says view-only.
- Device keys and `GK` live in each client's own storage. On the KOReader plugin that is KOReader's
  settings file, which is plaintext on the e-reader: anyone with the e-reader in hand can read the
  group key. The e-reader's own lock/encryption is the only protection there. Revoke a lost e-reader
  from another device (this rotates `GK`).
- The server sees metadata: group size, packet sizes and times, IP addresses.

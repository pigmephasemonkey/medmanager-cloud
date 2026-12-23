# Cloud Connect test vectors

Made by the MedManager app's merge engine (`port/MedManager.Core.Tests/SyncVectorWriter.cs`, run with
`MMCC_VECTORS_OUT=<this folder>`). Every client's engine must give the same results.

- `<case>.json` + `<case>.before.db` (apply cases): device `bbbb…` (B) was paired with `aaaa…` (A) by a
  snapshot. `before_db` is B's database (schema 14, sync on) before the packet; `changes` is the packet's
  `changes` array from A; `after` is B's state after applying it, `result` the counts.
  State = every synced row as a JSON array of `<table>#columns` (sorted as text), plus `sync_clock`,
  `sync_tombstone`, `sync_quantity_op`, `sync_conflict` (local times such as `deleted_at` left out).
- `collect.json` + `collect.before.db`: B's database with local edits in its outbox; `changes` is what
  collecting must produce, `after_squash` the state after the quantity squash (ids of merged ops are random).
- `packet.json`: a sealed `changes` packet with fixed group key and a signing key (PKCS#8), the derived
  sub-keys, a sealed device name, a picture id, a recovery code and its backup token.

Notes: `f` in a `set` may also hold the key columns; receivers ignore those (they come from `k`).
- `held-v2.json` (not an apply case, so not in `index.json`): `dh_sig`, a device's signature over its own
  key-exchange key (PROTOCOL.md §6; fixed signing and key-exchange keys, the signed text and one signature, which
  must verify: ECDSA is randomized), and `pwp2`, the second move proof (§11.2; same GK, PK and H as the `pwp` vector,
  which is repeated as `pwp_v1`; `pwp` itself is removed, servers refuse it). The servers' tests use it (`tests/run.php`, `tests/api/held.mjs`).

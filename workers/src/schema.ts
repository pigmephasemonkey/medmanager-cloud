// D1 (SQLite) schema. Same tables and columns as ../../migrations/*.sql for MariaDB, with one addition:
// packets.env holds the envelope when it is small enough for a D1 row, otherwise packets.env_key names
// the R2 object that holds it (a D1 row holds at most 2 MB; packets go up to 5 MB).
//
// Applied on the first request each Worker instance serves, tracked in schema_migrations, like the PHP
// server does. Add new migrations to the end of the list; never edit one that has shipped.

export const MIGRATIONS: { name: string; statements: string[] }[] = [
  {
    name: '001_init',
    statements: [
      `CREATE TABLE IF NOT EXISTS sync_groups (
        id TEXT NOT NULL PRIMARY KEY,
        epoch INTEGER NOT NULL DEFAULT 1,
        kdf TEXT NOT NULL,
        created INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS devices (
        id TEXT NOT NULL PRIMARY KEY,
        group_id TEXT NOT NULL,
        sign_pub TEXT NOT NULL,
        dh_pub TEXT NOT NULL,
        name TEXT NULL,
        status TEXT NOT NULL,
        view_only INTEGER NOT NULL DEFAULT 0,
        approved_by TEXT NULL,
        approval TEXT NULL,
        needs_resync INTEGER NOT NULL DEFAULT 0,
        created INTEGER NOT NULL,
        last_seen INTEGER NULL,
        resync_since INTEGER NULL)`,
      `CREATE INDEX IF NOT EXISTS ix_devices_group ON devices (group_id)`,
      `CREATE TABLE IF NOT EXISTS challenges (
        challenge TEXT NOT NULL PRIMARY KEY,
        device_id TEXT NOT NULL,
        expires INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS tokens (
        token_hash TEXT NOT NULL PRIMARY KEY,
        device_id TEXT NOT NULL,
        expires INTEGER NOT NULL)`,
      `CREATE INDEX IF NOT EXISTS ix_tokens_device ON tokens (device_id)`,
      `CREATE TABLE IF NOT EXISTS pairings (
        id TEXT NOT NULL PRIMARY KEY,
        group_id TEXT NOT NULL,
        code_hash TEXT NOT NULL,
        approver_id TEXT NOT NULL,
        view_only INTEGER NOT NULL DEFAULT 0,
        new_device_id TEXT NULL,
        status TEXT NOT NULL,
        wrapped TEXT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS ux_pairings_code ON pairings (code_hash)`,
      // AUTOINCREMENT: a pid is never reused, even after the newest packet is deleted.
      `CREATE TABLE IF NOT EXISTS packets (
        pid INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id TEXT NOT NULL,
        sender TEXT NOT NULL,
        seq INTEGER NOT NULL,
        kind TEXT NOT NULL,
        packet_id TEXT NOT NULL,
        env TEXT NULL,
        env_key TEXT NULL,
        size INTEGER NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS ux_packets_sender_seq ON packets (sender, seq)`,
      `CREATE UNIQUE INDEX IF NOT EXISTS ux_packets_id ON packets (packet_id)`,
      `CREATE INDEX IF NOT EXISTS ix_packets_group ON packets (group_id)`,
      `CREATE INDEX IF NOT EXISTS ix_packets_expires ON packets (expires)`,
      `CREATE TABLE IF NOT EXISTS deliveries (
        pid INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        acked INTEGER NULL,
        PRIMARY KEY (pid, device_id))`,
      `CREATE INDEX IF NOT EXISTS ix_deliveries_device ON deliveries (device_id, acked, pid)`,
      `CREATE TABLE IF NOT EXISTS backups (
        group_id TEXT NOT NULL PRIMARY KEY,
        token_hash TEXT NOT NULL,
        blob_enc TEXT NOT NULL,
        updated INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS rate_limits (
        k TEXT NOT NULL PRIMARY KEY,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL)`,
    ],
  },
  // (002_resync_since is part of 001 here: D1 started with devices.resync_since.)
  {
    // Moving a sync group to another server, and changing a device's key (PROTOCOL.md §11). Same as
    // ../../migrations/003_move.sql. sync_groups.state: active | moving_out | importing.
    name: '003_move',
    statements: [
      `ALTER TABLE sync_groups ADD COLUMN state TEXT NOT NULL DEFAULT 'active'`,
      // A rotated device's row points at the row of its new key.
      `ALTER TABLE devices ADD COLUMN replaced_by TEXT NULL`,
      // A writer's signed request that this device make a new key: {"by","created","s"}.
      `ALTER TABLE devices ADD COLUMN rotate_request TEXT NULL`,
      // Revoked or rotated rows of an imported group whose id is already taken here by another group.
      `CREATE TABLE IF NOT EXISTS retired_devices (
        group_id TEXT NOT NULL,
        id TEXT NOT NULL,
        sign_pub TEXT NOT NULL,
        dh_pub TEXT NOT NULL,
        name TEXT NULL,
        status TEXT NOT NULL,
        view_only INTEGER NOT NULL DEFAULT 0,
        approved_by TEXT NULL,
        approval TEXT NULL,
        replaced_by TEXT NULL,
        created INTEGER NOT NULL,
        PRIMARY KEY (group_id, id))`,
      // One row per move and role: 'out' on the old server, 'in' on the new one.
      `CREATE TABLE IF NOT EXISTS moves (
        order_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        group_id TEXT NOT NULL,
        order_text TEXT NOT NULL,
        order_sig TEXT NOT NULL,
        gkp TEXT NOT NULL,
        pwp TEXT NOT NULL,
        state TEXT NOT NULL,
        expires INTEGER NOT NULL,
        receipt_prepared TEXT NULL,
        receipt_final TEXT NULL,
        receipt_revert TEXT NULL,
        peer_receipt TEXT NULL,
        resync TEXT NULL,
        created INTEGER NOT NULL,
        updated INTEGER NOT NULL,
        PRIMARY KEY (order_hash, role))`,
      `CREATE INDEX IF NOT EXISTS ix_moves_group ON moves (group_id, role, state)`,
      // Devices of a group that moved away: auth/challenge answers 410 group_moved for these ids.
      `CREATE TABLE IF NOT EXISTS moved_devices (
        device_id TEXT NOT NULL,
        order_hash TEXT NOT NULL,
        PRIMARY KEY (device_id, order_hash))`,
    ],
  },
  {
    // What each device reports it is (PUT /v1/devices/self/kind). Same as ../../migrations/004_device_kind.sql.
    name: '004_device_kind',
    statements: [
      `ALTER TABLE devices ADD COLUMN kind TEXT NULL`,
      `ALTER TABLE devices ADD COLUMN holds_all INTEGER NULL`,
    ],
  },
  {
    // A device's signature over its own key-exchange key (§6) and the second move proof pwp2 (§11.2). Same as
    // ../../migrations/005_dh_sig_pwp2.sql (moves.pwp stays NOT NULL there; an order with only pwp2 stores '').
    name: '005_dh_sig_pwp2',
    statements: [
      `ALTER TABLE devices ADD COLUMN dh_sig TEXT NULL`,
      `ALTER TABLE retired_devices ADD COLUMN dh_sig TEXT NULL`,
      `ALTER TABLE moves ADD COLUMN pwp2 TEXT NULL`,
    ],
  },
  {
    // The first move proof pwp is removed (PROTOCOL.md §11.2): clear every stored one. The column stays (NOT NULL, ''
    // from now on) for the previous release. Re-runnable. Same as ../../migrations/006_clear_pwp.sql.
    name: '006_clear_pwp',
    statements: [
      `UPDATE moves SET pwp = '' WHERE pwp <> ''`,
    ],
  },
];

let migrated = false;

export async function migrate(db: D1Database): Promise<void> {
  if (migrated) return;
  await db.prepare('CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT NOT NULL PRIMARY KEY, applied INTEGER NOT NULL)').run();
  const applied = async () =>
    new Set((await db.prepare('SELECT name FROM schema_migrations').all<{ name: string }>()).results.map((r) => r.name));
  let done = await applied();
  for (const m of MIGRATIONS) {
    if (done.has(m.name)) continue;
    try {
      // A batch is one transaction: the migration and its schema_migrations row land together.
      await db.batch([
        ...m.statements.map((s) => db.prepare(s)),
        db.prepare('INSERT INTO schema_migrations (name, applied) VALUES (?, ?)').bind(m.name, Date.now()),
      ]);
    } catch (e) {
      done = await applied(); // another instance may have applied it at the same moment
      if (done.has(m.name)) continue;
      // A batch is all or nothing, but a database changed by hand (or by an older wrangler d1 migrations run) may
      // already have some of the columns: run the statements one by one and skip those that already took effect,
      // as the PHP server does (MySQL errors 1050/1060/1061 there).
      if (!/duplicate column name|already exists/i.test(String(e))) throw e;
      for (const s of m.statements) {
        try {
          await db.prepare(s).run();
        } catch (e2) {
          if (!/duplicate column name|already exists/i.test(String(e2))) throw e2;
        }
      }
      await db.prepare('INSERT OR IGNORE INTO schema_migrations (name, applied) VALUES (?, ?)').bind(m.name, Date.now()).run();
    }
  }
  migrated = true;
}

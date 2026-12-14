-- Moving a sync group to another server, and changing a device's key (PROTOCOL.md §11).
-- sync_groups.state: active | moving_out (old server, frozen) | importing (new server, not yet live)
ALTER TABLE sync_groups ADD COLUMN state VARCHAR(16) NOT NULL DEFAULT 'active';
-- A rotated device's row points at the row of its new key.
ALTER TABLE devices ADD COLUMN replaced_by CHAR(32) NULL;
-- A writer's signed request that this device make a new key: {"by","created","s"}.
ALTER TABLE devices ADD COLUMN rotate_request TEXT NULL;
-- Revoked or rotated rows of an imported group whose id is already taken here by another group.
CREATE TABLE IF NOT EXISTS retired_devices (
  group_id CHAR(32) NOT NULL,
  id CHAR(32) NOT NULL,
  sign_pub TEXT NOT NULL,
  dh_pub TEXT NOT NULL,
  name TEXT NULL,
  status VARCHAR(16) NOT NULL,
  view_only TINYINT NOT NULL DEFAULT 0,
  approved_by CHAR(32) NULL,
  approval TEXT NULL,
  replaced_by CHAR(32) NULL,
  created BIGINT NOT NULL,
  PRIMARY KEY (group_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- One row per move and role: 'out' on the old server, 'in' on the new one.
CREATE TABLE IF NOT EXISTS moves (
  order_hash CHAR(64) NOT NULL,
  role VARCHAR(3) NOT NULL,
  group_id CHAR(32) NOT NULL,
  order_text MEDIUMTEXT NOT NULL,
  order_sig TEXT NOT NULL,
  gkp TEXT NOT NULL,
  pwp TEXT NOT NULL,
  state VARCHAR(16) NOT NULL,
  expires BIGINT NOT NULL,
  receipt_prepared TEXT NULL,
  receipt_final MEDIUMTEXT NULL,
  receipt_revert TEXT NULL,
  peer_receipt MEDIUMTEXT NULL,
  resync TEXT NULL,
  created BIGINT NOT NULL,
  updated BIGINT NOT NULL,
  PRIMARY KEY (order_hash, role),
  KEY ix_moves_group (group_id, role, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- Devices of a group that moved away: auth/challenge answers 410 group_moved for these ids.
CREATE TABLE IF NOT EXISTS moved_devices (
  device_id CHAR(32) NOT NULL,
  order_hash CHAR(64) NOT NULL,
  PRIMARY KEY (device_id, order_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin

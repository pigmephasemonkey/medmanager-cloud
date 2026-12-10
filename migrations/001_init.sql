-- Cloud Connect server schema v1 (MariaDB 10.11+ / MySQL 8)
CREATE TABLE IF NOT EXISTS sync_groups (
  id CHAR(32) NOT NULL PRIMARY KEY,
  epoch INT NOT NULL DEFAULT 1,
  kdf TEXT NOT NULL,
  created BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS devices (
  id CHAR(32) NOT NULL PRIMARY KEY,
  group_id CHAR(32) NOT NULL,
  sign_pub TEXT NOT NULL,
  dh_pub TEXT NOT NULL,
  name TEXT NULL,
  status VARCHAR(16) NOT NULL,
  view_only TINYINT NOT NULL DEFAULT 0,
  approved_by CHAR(32) NULL,
  approval TEXT NULL,
  needs_resync TINYINT NOT NULL DEFAULT 0,
  created BIGINT NOT NULL,
  last_seen BIGINT NULL,
  KEY ix_devices_group (group_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS challenges (
  challenge VARCHAR(64) NOT NULL PRIMARY KEY,
  device_id CHAR(32) NOT NULL,
  expires BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS tokens (
  token_hash CHAR(64) NOT NULL PRIMARY KEY,
  device_id CHAR(32) NOT NULL,
  expires BIGINT NOT NULL,
  KEY ix_tokens_device (device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS pairings (
  id CHAR(32) NOT NULL PRIMARY KEY,
  group_id CHAR(32) NOT NULL,
  code_hash CHAR(64) NOT NULL,
  approver_id CHAR(32) NOT NULL,
  view_only TINYINT NOT NULL DEFAULT 0,
  new_device_id CHAR(32) NULL,
  status VARCHAR(16) NOT NULL,
  wrapped TEXT NULL,
  created BIGINT NOT NULL,
  expires BIGINT NOT NULL,
  UNIQUE KEY ux_pairings_code (code_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS packets (
  pid BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  group_id CHAR(32) NOT NULL,
  sender CHAR(32) NOT NULL,
  seq BIGINT NOT NULL,
  kind VARCHAR(16) NOT NULL,
  packet_id CHAR(32) NOT NULL,
  env LONGTEXT NOT NULL,
  size INT NOT NULL,
  created BIGINT NOT NULL,
  expires BIGINT NOT NULL,
  UNIQUE KEY ux_packets_sender_seq (sender, seq),
  UNIQUE KEY ux_packets_id (packet_id),
  KEY ix_packets_group (group_id),
  KEY ix_packets_expires (expires)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS deliveries (
  pid BIGINT NOT NULL,
  device_id CHAR(32) NOT NULL,
  acked BIGINT NULL,
  PRIMARY KEY (pid, device_id),
  KEY ix_deliveries_device (device_id, acked, pid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS backups (
  group_id CHAR(32) NOT NULL PRIMARY KEY,
  token_hash CHAR(64) NOT NULL,
  blob_enc TEXT NOT NULL,
  updated BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS rate_limits (
  k VARCHAR(128) NOT NULL PRIMARY KEY,
  window_start BIGINT NOT NULL,
  count INT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- When the server last asked for a full copy for this device (approval, expired packets, a cleared
-- mailbox): senders resend one if it is newer than the copy they sent.
ALTER TABLE devices ADD COLUMN resync_since BIGINT NULL

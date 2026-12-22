-- What each device reports it is (PUT /v1/devices/self/kind), so clients can choose who sends a full copy
-- (PROTOCOL.md §6 step 6). kind: desktop | android64 | android32 | ereader | other. holds_all: 1 when the device
-- holds every record and every full picture. NULL until the device reports (older clients).
ALTER TABLE devices ADD COLUMN kind VARCHAR(16) NULL;
ALTER TABLE devices ADD COLUMN holds_all TINYINT NULL

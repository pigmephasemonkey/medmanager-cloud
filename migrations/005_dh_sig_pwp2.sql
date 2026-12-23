-- Each device's signature over its own key-exchange key (PROTOCOL.md §6, "Signed key-exchange keys"), and the
-- second move proof pwp2 (§11.2). Both NULL for rows and orders from older clients. One column per statement, so a
-- run that stopped half way finishes on the next run (errors 1060/1061 count as done, App::migrate()).
ALTER TABLE devices ADD COLUMN dh_sig TEXT NULL;
ALTER TABLE retired_devices ADD COLUMN dh_sig TEXT NULL;
-- moves.pwp stays NOT NULL for the previous release: an order with only pwp2 stores '' there (read back as null).
ALTER TABLE moves ADD COLUMN pwp2 TEXT NULL

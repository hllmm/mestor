CREATE TABLE IF NOT EXISTS messaging_notification_checkpoint (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    received INTEGER NOT NULL DEFAULT 0 CHECK (received >= 0),
    handled INTEGER NOT NULL DEFAULT 0 CHECK (handled BETWEEN 0 AND received)
) STRICT;
INSERT OR IGNORE INTO messaging_notification_checkpoint(id) VALUES (1);

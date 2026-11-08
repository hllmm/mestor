CREATE TABLE IF NOT EXISTS messaging_recovery_candidates (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    message BLOB PRIMARY KEY REFERENCES messaging_outbox(message) ON DELETE CASCADE,
    generation INTEGER NOT NULL CHECK (generation > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messaging_recovery_peer ON messaging_recovery_candidates(peer, generation);

CREATE TABLE IF NOT EXISTS messaging_recovery_attempts (
    message BLOB PRIMARY KEY REFERENCES messaging_outbox(message) ON DELETE CASCADE,
    attempt BLOB NOT NULL UNIQUE CHECK (length(attempt) = 16),
    generation INTEGER NOT NULL CHECK (generation > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_received_recovery (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    attempt BLOB NOT NULL CHECK (length(attempt) = 16),
    message BLOB NOT NULL CHECK (length(message) = 16),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    PRIMARY KEY (peer, attempt)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messaging_received_recovery_expiry ON messaging_received_recovery(expires_at);

CREATE TABLE IF NOT EXISTS messaging_recovery_preferences (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
) STRICT;
INSERT OR IGNORE INTO messaging_recovery_preferences(id) VALUES (1);

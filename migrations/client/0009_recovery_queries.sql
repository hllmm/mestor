CREATE TABLE IF NOT EXISTS messaging_recovery_queries (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    direction INTEGER NOT NULL CHECK (direction IN (1, 2)),
    request BLOB NOT NULL CHECK (length(request) = 16),
    generation INTEGER NOT NULL CHECK (generation > 1),
    result INTEGER NOT NULL CHECK (result BETWEEN 0 AND 2),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    submission BLOB NOT NULL UNIQUE CHECK (length(submission) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    ciphertext BLOB CHECK (length(ciphertext) BETWEEN 1 AND 65536),
    PRIMARY KEY (peer, direction)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_recovery_query_inbox (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    message BLOB NOT NULL CHECK (length(message) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_recovery_query_digest ON messaging_recovery_query_inbox(peer, digest);
CREATE INDEX IF NOT EXISTS messaging_recovery_query_ack ON messaging_recovery_query_inbox(sequence) WHERE pending = 1;
CREATE INDEX IF NOT EXISTS messaging_recovery_query_expiry ON messaging_recovery_query_inbox(expires_at);

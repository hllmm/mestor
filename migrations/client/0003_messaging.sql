CREATE TABLE IF NOT EXISTS messaging_context (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    service BLOB NOT NULL CHECK (length(service) = 64),
    account BLOB NOT NULL CHECK (length(account) = 16),
    generation INTEGER NOT NULL CHECK (generation > 0),
    local_identity BLOB NOT NULL CHECK (length(local_identity) BETWEEN 28 AND 512)
) STRICT;

CREATE TABLE IF NOT EXISTS messaging_signal (
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 4),
    locator BLOB NOT NULL CHECK (length(locator) BETWEEN 1 AND 64),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 28 AND 2097152),
    PRIMARY KEY (kind, locator)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_publications (
    key_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (key_id BETWEEN 1 AND 4294967295),
    publication BLOB NOT NULL UNIQUE CHECK (length(publication) = 16),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1))
) STRICT;

CREATE TABLE IF NOT EXISTS messaging_history (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    direction INTEGER NOT NULL CHECK (direction IN (1, 2)),
    message BLOB NOT NULL CHECK (length(message) = 16),
    content BLOB NOT NULL CHECK (length(content) BETWEEN 29 AND 16412),
    PRIMARY KEY (peer, direction, message)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_outbox (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    direction INTEGER NOT NULL DEFAULT 1 CHECK (direction = 1),
    message BLOB PRIMARY KEY CHECK (length(message) = 16),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    ciphertext BLOB CHECK (length(ciphertext) BETWEEN 1 AND 65536),
    FOREIGN KEY (peer, direction, message) REFERENCES messaging_history(peer, direction, message)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messaging_outbox_pending ON messaging_outbox(created_at, message)
    WHERE ciphertext IS NOT NULL;

CREATE TABLE IF NOT EXISTS messaging_deliveries (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    direction INTEGER NOT NULL DEFAULT 2 CHECK (direction = 2),
    message BLOB NOT NULL CHECK (length(message) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1)),
    FOREIGN KEY (peer, direction, message) REFERENCES messaging_history(peer, direction, message)
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_delivery_digest ON messaging_deliveries(peer, digest);
CREATE INDEX IF NOT EXISTS messaging_pending_ack ON messaging_deliveries(sequence) WHERE pending = 1;

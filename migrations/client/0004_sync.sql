CREATE TABLE IF NOT EXISTS messaging_sync_preferences (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    read_receipts INTEGER NOT NULL DEFAULT 0 CHECK (read_receipts IN (0, 1))
) STRICT;
INSERT OR IGNORE INTO messaging_sync_preferences(id) VALUES (1);

CREATE TABLE IF NOT EXISTS messaging_sync_status (
    message BLOB PRIMARY KEY REFERENCES messaging_outbox(message) ON DELETE CASCADE,
    receipt_kind INTEGER NOT NULL DEFAULT 0 CHECK (receipt_kind BETWEEN 0 AND 2),
    expired INTEGER NOT NULL DEFAULT 0 CHECK (expired IN (0, 1)),
    expires_at INTEGER CHECK (expires_at > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_receipt_outbox (
    submission BLOB PRIMARY KEY CHECK (length(submission) = 16),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    message BLOB NOT NULL CHECK (length(message) = 16),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2)),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    ciphertext BLOB CHECK (length(ciphertext) BETWEEN 1 AND 65536),
    UNIQUE (peer, message, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messaging_receipts_pending ON messaging_receipt_outbox(peer, created_at, submission)
    WHERE ciphertext IS NOT NULL;

CREATE TABLE IF NOT EXISTS messaging_receipt_inbox (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    message BLOB NOT NULL REFERENCES messaging_outbox(message),
    kind INTEGER NOT NULL CHECK (kind IN (1, 2)),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_receipts_digest ON messaging_receipt_inbox(peer, digest);
CREATE INDEX IF NOT EXISTS messaging_receipts_ack ON messaging_receipt_inbox(sequence) WHERE pending = 1;

CREATE TABLE IF NOT EXISTS messaging_mailbox_access (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    protected BLOB NOT NULL CHECK (length(protected) = 92)
) STRICT;

CREATE TABLE IF NOT EXISTS messaging_ack_deadlines (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_ack_expiry ON messaging_ack_deadlines(expires_at, sequence);

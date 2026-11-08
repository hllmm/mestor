CREATE TABLE IF NOT EXISTS messaging_introductions (
    peer BLOB PRIMARY KEY CHECK (length(peer) = 16),
    certificate BLOB NOT NULL CHECK (length(certificate) = 153),
    sealed BLOB NOT NULL CHECK (length(sealed) BETWEEN 29 AND 512)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_invite_secrets (
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    request BLOB NOT NULL CHECK (length(request) = 16),
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 3),
    sealed BLOB NOT NULL CHECK (length(sealed) = 60),
    PRIMARY KEY (peer, request, kind)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messaging_invite_outbox (
    submission BLOB PRIMARY KEY CHECK (length(submission) = 16),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    request BLOB NOT NULL CHECK (length(request) = 16),
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 5),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    capability BLOB NOT NULL CHECK (length(capability) = 60),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    ciphertext BLOB CHECK (length(ciphertext) BETWEEN 1 AND 16384),
    UNIQUE(peer, request, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messaging_invite_pending ON messaging_invite_outbox(created_at, submission)
    WHERE ciphertext IS NOT NULL;

CREATE TABLE IF NOT EXISTS messaging_invite_inbox (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    pending INTEGER NOT NULL DEFAULT 1 CHECK (pending IN (0, 1))
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_invite_ack ON messaging_invite_inbox(sequence) WHERE pending = 1;
CREATE INDEX IF NOT EXISTS messaging_invite_digest ON messaging_invite_inbox(peer, digest);

CREATE TABLE IF NOT EXISTS messaging_invite_drafts (
    peer BLOB PRIMARY KEY CHECK (length(peer) = 16),
    request BLOB NOT NULL CHECK (length(request) = 16),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE mailbox_capabilities (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    owner BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    generation INTEGER NOT NULL CHECK (generation > 0),
    scope INTEGER NOT NULL CHECK (scope BETWEEN 1 AND 4),
    contact BLOB NOT NULL CHECK (length(contact) = 16),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    CHECK ((scope <= 2) = (contact != zeroblob(16)))
) STRICT, WITHOUT ROWID;

CREATE INDEX mailbox_capabilities_owner ON mailbox_capabilities(owner, generation, contact);
CREATE INDEX mailbox_capabilities_contact ON mailbox_capabilities(owner, contact);

CREATE TRIGGER mailbox_revoke_generation AFTER UPDATE OF revoked_at ON device_authorizations
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM mailbox_capabilities WHERE owner = NEW.account_id AND generation = NEW.generation;
END;

CREATE TABLE mailbox_contacts (
    owner BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    contact BLOB NOT NULL CHECK (length(contact) = 16 AND contact != zeroblob(16)),
    blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked IN (0, 1)),
    PRIMARY KEY (owner, contact)
) STRICT, WITHOUT ROWID;

CREATE TABLE mailbox_totals (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    queued_bytes INTEGER NOT NULL CHECK (queued_bytes >= 0),
    receipts INTEGER NOT NULL CHECK (receipts >= 0)
) STRICT;
INSERT INTO mailbox_totals VALUES (1, 0, 0);

CREATE TABLE mailbox_entries (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT CHECK (sequence > 0),
    owner BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    scope INTEGER NOT NULL CHECK (scope IN (1, 2)),
    contact BLOB NOT NULL CHECK (length(contact) = 16 AND contact != zeroblob(16)),
    submission BLOB NOT NULL CHECK (length(submission) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    accepted_at INTEGER NOT NULL CHECK (accepted_at > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > accepted_at),
    purge_at INTEGER NOT NULL CHECK (purge_at >= expires_at),
    ciphertext BLOB CHECK (length(ciphertext) BETWEEN 1 AND 65536),
    UNIQUE (owner, scope, contact, submission)
) STRICT;

CREATE INDEX mailbox_entries_owner ON mailbox_entries(owner, sequence);
CREATE INDEX mailbox_entries_queue ON mailbox_entries(owner, sequence) WHERE ciphertext IS NOT NULL;
CREATE INDEX mailbox_entries_expiry ON mailbox_entries(expires_at, sequence) WHERE ciphertext IS NOT NULL;
CREATE INDEX mailbox_entries_purge ON mailbox_entries(purge_at, sequence);

CREATE TRIGGER mailbox_entry_inserted AFTER INSERT ON mailbox_entries
BEGIN
    UPDATE mailbox_totals SET queued_bytes = queued_bytes + coalesce(length(NEW.ciphertext), 0),
        receipts = receipts + 1 WHERE id = 1;
END;
CREATE TRIGGER mailbox_ciphertext_updated AFTER UPDATE OF ciphertext ON mailbox_entries
BEGIN
    UPDATE mailbox_totals SET queued_bytes = queued_bytes - coalesce(length(OLD.ciphertext), 0)
        + coalesce(length(NEW.ciphertext), 0) WHERE id = 1;
END;
CREATE TRIGGER mailbox_entry_deleted AFTER DELETE ON mailbox_entries
BEGIN
    UPDATE mailbox_totals SET queued_bytes = queued_bytes - coalesce(length(OLD.ciphertext), 0),
        receipts = receipts - 1 WHERE id = 1;
END;

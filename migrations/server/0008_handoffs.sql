CREATE TABLE device_handoffs (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    source_generation INTEGER NOT NULL CHECK (source_generation > 0),
    operation BLOB NOT NULL CHECK (length(operation) = 16),
    destination_key BLOB NOT NULL CHECK (length(destination_key) = 32),
    archive_digest BLOB NOT NULL CHECK (length(archive_digest) = 32),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    FOREIGN KEY (account_id, source_generation)
        REFERENCES device_authorizations(account_id, generation) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

ALTER TABLE device_authorizations ADD COLUMN handoff_operation BLOB
    CHECK (handoff_operation IS NULL OR length(handoff_operation) = 16);
ALTER TABLE device_authorizations ADD COLUMN handoff_digest BLOB
    CHECK ((handoff_digest IS NULL AND handoff_operation IS NULL)
        OR (handoff_digest IS NOT NULL AND length(handoff_digest) = 32 AND handoff_operation IS NOT NULL));

CREATE TRIGGER handoff_revoke_generation AFTER UPDATE OF revoked_at ON device_authorizations
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM device_handoffs WHERE account_id = NEW.account_id AND source_generation = NEW.generation;
END;

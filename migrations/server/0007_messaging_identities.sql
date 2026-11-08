CREATE TABLE messaging_certificates (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    generation INTEGER NOT NULL CHECK (generation > 0),
    certificate BLOB NOT NULL CHECK (length(certificate) = 153),
    FOREIGN KEY (account_id, generation)
        REFERENCES device_authorizations(account_id, generation) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TRIGGER messaging_unpublish_generation AFTER UPDATE OF revoked_at ON device_authorizations
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM messaging_certificates WHERE account_id = NEW.account_id AND generation = NEW.generation;
END;

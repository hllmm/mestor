CREATE TABLE prekey_heads (
    owner BLOB NOT NULL,
    generation INTEGER NOT NULL,
    last_id INTEGER NOT NULL CHECK (last_id BETWEEN 1 AND 4294967295),
    PRIMARY KEY (owner, generation),
    FOREIGN KEY (owner, generation) REFERENCES device_authorizations(account_id, generation) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE prekey_bundles (
    sequence INTEGER PRIMARY KEY,
    owner BLOB NOT NULL,
    generation INTEGER NOT NULL,
    key_id INTEGER NOT NULL CHECK (key_id BETWEEN 1 AND 4294967295),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    bundle BLOB NOT NULL CHECK (length(bundle) = 1771),
    claimant BLOB CHECK (length(claimant) = 32),
    claim BLOB CHECK (length(claim) = 16),
    CHECK ((claim IS NULL) = (claimant IS NULL)),
    UNIQUE (owner, generation, key_id),
    FOREIGN KEY (owner, generation) REFERENCES prekey_heads(owner, generation) ON DELETE CASCADE
) STRICT;
CREATE INDEX prekey_expiry ON prekey_bundles(expires_at, sequence);
CREATE UNIQUE INDEX prekey_claims ON prekey_bundles(owner, generation, claimant, claim) WHERE claim IS NOT NULL;

CREATE TRIGGER prekey_revoke_generation AFTER UPDATE OF revoked_at ON device_authorizations
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM prekey_heads WHERE owner = NEW.account_id AND generation = NEW.generation;
END;

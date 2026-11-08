CREATE TABLE recovery_keys (
    account_id BLOB PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    credential_revision INTEGER NOT NULL CHECK (credential_revision > 0),
    locator BLOB NOT NULL UNIQUE CHECK (length(locator) = 32),
    verifier BLOB NOT NULL CHECK (length(verifier) = 32),
    encrypted_envelope BLOB NOT NULL CHECK (length(encrypted_envelope) = 61)
) STRICT, WITHOUT ROWID;

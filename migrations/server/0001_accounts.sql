CREATE TABLE accounts (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    display_name TEXT NOT NULL DEFAULT '' CHECK (length(CAST(display_name AS BLOB)) <= 128),
    discoverable INTEGER NOT NULL DEFAULT 0 CHECK (discoverable IN (0, 1)),
    deleted_at INTEGER CHECK (deleted_at >= created_at)
) STRICT, WITHOUT ROWID;

CREATE TABLE usernames (
    canonical TEXT PRIMARY KEY CHECK (
        length(canonical) BETWEEN 3 AND 32
        AND length(CAST(canonical AS BLOB)) = length(canonical)
        AND canonical NOT GLOB '*[^a-z0-9_]*'
    ),
    account_id BLOB REFERENCES accounts(account_id) ON DELETE RESTRICT,
    retired_at INTEGER CHECK (retired_at >= 0),
    CHECK ((retired_at IS NULL) = (account_id IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX usernames_one_active ON usernames(account_id) WHERE account_id IS NOT NULL;

CREATE TABLE opaque_credentials (
    account_id BLOB PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    suite INTEGER NOT NULL CHECK (suite BETWEEN 1 AND 65535),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 4096),
    UNIQUE (account_id, revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE public_identities (
    account_id BLOB PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    format INTEGER NOT NULL CHECK (format BETWEEN 1 AND 65535),
    ownership_public_key BLOB NOT NULL CHECK (length(ownership_public_key) BETWEEN 32 AND 128),
    record BLOB NOT NULL CHECK (length(record) BETWEEN 1 AND 8192)
) STRICT, WITHOUT ROWID;

CREATE TABLE identity_backups (
    account_id BLOB PRIMARY KEY,
    credential_revision INTEGER NOT NULL CHECK (credential_revision > 0),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
    format INTEGER NOT NULL CHECK (format BETWEEN 1 AND 65535),
    encrypted_envelope BLOB NOT NULL CHECK (length(encrypted_envelope) BETWEEN 1 AND 65536),
    FOREIGN KEY (account_id, credential_revision) REFERENCES opaque_credentials(account_id, revision)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) STRICT, WITHOUT ROWID;

CREATE TABLE device_authorizations (
    account_id BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    generation INTEGER NOT NULL CHECK (generation > 0),
    device_public_key BLOB NOT NULL CHECK (length(device_public_key) BETWEEN 32 AND 128),
    authorized_at INTEGER NOT NULL CHECK (authorized_at >= 0),
    revoked_at INTEGER CHECK (revoked_at >= authorized_at),
    PRIMARY KEY (account_id, generation)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX devices_one_active ON device_authorizations(account_id) WHERE revoked_at IS NULL;

CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id BLOB NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    credential_revision INTEGER NOT NULL CHECK (credential_revision > 0),
    scope TEXT NOT NULL CHECK (scope IN ('device', 'recovery')),
    device_generation INTEGER,
    recovery_device_public_key BLOB,
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    revoked_at INTEGER CHECK (revoked_at >= created_at),
    FOREIGN KEY (account_id, device_generation) REFERENCES device_authorizations(account_id, generation)
        ON DELETE CASCADE,
    CHECK (
        (scope = 'device' AND device_generation IS NOT NULL AND recovery_device_public_key IS NULL)
        OR (scope = 'recovery' AND device_generation IS NULL AND recovery_device_public_key IS NOT NULL
            AND length(recovery_device_public_key) BETWEEN 32 AND 128)
    )
) STRICT, WITHOUT ROWID;

CREATE INDEX sessions_account_device ON sessions(account_id, device_generation);
CREATE INDEX sessions_expiry ON sessions(expires_at);

CREATE TABLE captcha_challenges (
    challenge_id BLOB PRIMARY KEY CHECK (length(challenge_id) = 16),
    operation_id BLOB NOT NULL CHECK (length(operation_id) = 16),
    context_hash BLOB NOT NULL CHECK (length(context_hash) = 32),
    parameters BLOB NOT NULL CHECK (length(parameters) BETWEEN 1 AND 4096),
    attempts_remaining INTEGER NOT NULL DEFAULT 3 CHECK (attempts_remaining BETWEEN 0 AND 3),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    solved_at INTEGER CHECK (solved_at >= created_at AND solved_at < expires_at),
    UNIQUE (challenge_id, operation_id, context_hash)
) STRICT, WITHOUT ROWID;

CREATE INDEX captcha_challenges_expiry ON captcha_challenges(expires_at);

CREATE TABLE registration_authorizations (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    challenge_id BLOB UNIQUE,
    operation_id BLOB NOT NULL CHECK (length(operation_id) = 16),
    context_hash BLOB NOT NULL CHECK (length(context_hash) = 32),
    source TEXT NOT NULL CHECK (source IN ('captcha', 'operator')),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    consumed_at INTEGER CHECK (consumed_at >= created_at AND consumed_at < expires_at),
    CHECK ((source = 'captcha') = (challenge_id IS NOT NULL)),
    FOREIGN KEY (challenge_id, operation_id, context_hash)
        REFERENCES captcha_challenges(challenge_id, operation_id, context_hash) ON DELETE RESTRICT
) STRICT, WITHOUT ROWID;

CREATE INDEX registration_authorizations_expiry ON registration_authorizations(expires_at);

CREATE TABLE operation_receipts (
    scope_hash BLOB NOT NULL CHECK (length(scope_hash) = 32),
    operation_id BLOB NOT NULL CHECK (length(operation_id) = 16),
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 65535),
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    account_id BLOB REFERENCES accounts(account_id) ON DELETE SET NULL,
    account_revision INTEGER CHECK (account_revision > 0),
    device_generation INTEGER CHECK (device_generation > 0),
    result_code INTEGER NOT NULL CHECK (result_code BETWEEN 0 AND 65535),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    PRIMARY KEY (scope_hash, operation_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX operation_receipts_account ON operation_receipts(account_id);
CREATE INDEX operation_receipts_expiry ON operation_receipts(expires_at);

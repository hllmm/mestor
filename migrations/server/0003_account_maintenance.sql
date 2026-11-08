CREATE TABLE mailbox_provider_preferences (
    account_id BLOB PRIMARY KEY REFERENCES accounts(account_id) ON DELETE CASCADE,
    hostname TEXT NOT NULL CHECK (
        length(hostname) = 62 AND length(CAST(hostname AS BLOB)) = 62
        AND substr(hostname, 57) = '.onion' AND substr(hostname, 1, 56) NOT GLOB '*[^a-z2-7]*'
    ),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535)
) STRICT, WITHOUT ROWID;

CREATE INDEX accounts_pending_cleanup ON accounts(deleted_at, account_id) WHERE deleted_at IS NOT NULL;

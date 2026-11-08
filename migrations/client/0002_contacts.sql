CREATE TABLE IF NOT EXISTS contacts_context (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    service BLOB NOT NULL CHECK (length(service) = 64),
    local_account BLOB NOT NULL CHECK (length(local_account) = 16)
) STRICT;

CREATE TABLE IF NOT EXISTS contacts (
    peer BLOB PRIMARY KEY CHECK (length(peer) = 16),
    ownership_key BLOB NOT NULL CHECK (length(ownership_key) = 32),
    messaging_key BLOB NOT NULL CHECK (length(messaging_key) = 33),
    generation INTEGER NOT NULL CHECK (generation > 0),
    authorization BLOB NOT NULL CHECK (length(authorization) = 64),
    username TEXT,
    remote_contact_cap BLOB CHECK (length(remote_contact_cap) = 60),
    state INTEGER NOT NULL CHECK (state BETWEEN 1 AND 7),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    pending_fence INTEGER NOT NULL DEFAULT 0 CHECK (pending_fence IN (0, 1))
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS contact_requests (
    peer BLOB NOT NULL REFERENCES contacts(peer) ON DELETE CASCADE,
    request BLOB NOT NULL CHECK (length(request) = 16),
    direction INTEGER NOT NULL CHECK (direction IN (1, 2)),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    remote_reply_cap BLOB CHECK (length(remote_reply_cap) = 60),
    decision INTEGER NOT NULL DEFAULT 0 CHECK (decision IN (0, 1, 2)),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
    PRIMARY KEY (peer, request)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contact_requests_expiry ON contact_requests(expires_at, peer, request);

CREATE TABLE IF NOT EXISTS contact_events (
    peer BLOB NOT NULL REFERENCES contacts(peer) ON DELETE CASCADE,
    request BLOB NOT NULL CHECK (length(request) = 16),
    direction INTEGER NOT NULL CHECK (direction IN (1, 2)),
    action INTEGER NOT NULL CHECK (action BETWEEN 1 AND 5),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    PRIMARY KEY (peer, request, direction, action)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contact_events_expiry ON contact_events(expires_at, peer, request, direction, action);

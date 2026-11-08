CREATE TABLE IF NOT EXISTS messaging_certificate (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    certificate BLOB NOT NULL CHECK (length(certificate) = 153)
) STRICT;

CREATE TABLE IF NOT EXISTS messaging_history_order (
    ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
    peer BLOB NOT NULL CHECK (length(peer) = 16),
    direction INTEGER NOT NULL CHECK (direction IN (1, 2)),
    message BLOB NOT NULL CHECK (length(message) = 16),
    hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1)),
    UNIQUE (peer, direction, message),
    FOREIGN KEY (peer, direction, message) REFERENCES messaging_history(peer, direction, message)
) STRICT;
CREATE INDEX IF NOT EXISTS messaging_history_visible ON messaging_history_order(peer, ordinal DESC)
    WHERE hidden = 0;
INSERT INTO messaging_history_order(peer, direction, message)
SELECT h.peer, h.direction, h.message FROM messaging_history h
LEFT JOIN messaging_outbox o ON h.direction = 1 AND h.message = o.message
WHERE NOT EXISTS (
    SELECT 1 FROM messaging_history_order p
    WHERE p.peer = h.peer AND p.direction = h.direction AND p.message = h.message
)
ORDER BY h.direction, coalesce(o.created_at,
    (SELECT min(sequence) FROM messaging_deliveries d WHERE d.peer = h.peer AND d.message = h.message)),
    h.peer, h.message;

CREATE TABLE IF NOT EXISTS messaging_chat_claims (
    peer BLOB PRIMARY KEY CHECK (length(peer) = 16),
    claim BLOB NOT NULL CHECK (length(claim) = 16)
) STRICT, WITHOUT ROWID;

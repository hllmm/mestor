CREATE TABLE IF NOT EXISTS contact_generation_changes (
    peer BLOB PRIMARY KEY REFERENCES contacts(peer) ON DELETE CASCADE,
    prior_generation INTEGER NOT NULL CHECK (prior_generation > 0),
    generation INTEGER NOT NULL CHECK (generation > prior_generation)
) STRICT, WITHOUT ROWID;

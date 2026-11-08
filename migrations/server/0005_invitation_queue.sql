ALTER TABLE mailbox_totals ADD COLUMN invitation_bytes INTEGER NOT NULL DEFAULT 0
    CHECK (invitation_bytes >= 0);
ALTER TABLE mailbox_totals ADD COLUMN invitation_receipts INTEGER NOT NULL DEFAULT 0
    CHECK (invitation_receipts >= 0);
UPDATE mailbox_totals SET invitation_bytes = coalesce((
    SELECT sum(length(ciphertext)) FROM mailbox_entries WHERE scope = 1
), 0), invitation_receipts = (
    SELECT count(*) FROM mailbox_entries WHERE scope = 1
) WHERE id = 1;

DROP INDEX mailbox_entries_queue;
CREATE INDEX mailbox_entries_queue ON mailbox_entries(owner, scope, sequence) WHERE ciphertext IS NOT NULL;

CREATE TRIGGER mailbox_invitation_inserted AFTER INSERT ON mailbox_entries WHEN NEW.scope = 1
BEGIN
    UPDATE mailbox_totals SET invitation_bytes = invitation_bytes
        + coalesce(length(NEW.ciphertext), 0),
        invitation_receipts = invitation_receipts + 1 WHERE id = 1;
END;
CREATE TRIGGER mailbox_invitation_updated AFTER UPDATE OF ciphertext ON mailbox_entries WHEN OLD.scope = 1
BEGIN
    UPDATE mailbox_totals SET invitation_bytes = invitation_bytes
        - coalesce(length(OLD.ciphertext), 0) + coalesce(length(NEW.ciphertext), 0) WHERE id = 1;
END;
CREATE TRIGGER mailbox_invitation_deleted AFTER DELETE ON mailbox_entries WHEN OLD.scope = 1
BEGIN
    UPDATE mailbox_totals SET invitation_bytes = invitation_bytes
        - coalesce(length(OLD.ciphertext), 0),
        invitation_receipts = invitation_receipts - 1 WHERE id = 1;
END;

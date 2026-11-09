use super::*;

impl Messaging {
    /// A checkpoint covers newly committed incoming text, including a new
    /// recovered message. Replayed envelopes and protocol controls never
    /// advance it.
    pub fn pending_notification(&self) -> Result<Option<u64>, Error> {
        let received: Option<i64> = self.db.query_row(
            "SELECT received FROM messaging_notification_checkpoint WHERE id = 1 AND received > handled",
            [], |row| row.get(0),
        ).optional()?;
        Ok(received.map(|value| value as u64))
    }

    /// A platform notification can be retried after interruption. Handle only
    /// the checkpoint that was observed, even if newer text arrived meanwhile.
    pub fn handle_notification(&self, checkpoint: u64) -> Result<(), Error> {
        self.db.execute(
            "UPDATE messaging_notification_checkpoint SET handled = ?1
             WHERE id = 1 AND handled < ?1 AND received >= ?1",
            [positive(checkpoint)?],
        )?;
        Ok(())
    }
}

pub(super) fn received(tx: &Connection) -> Result<(), Error> {
    tx.execute(
        "UPDATE messaging_notification_checkpoint SET received = received + 1 WHERE id = 1",
        [],
    )?;
    Ok(())
}

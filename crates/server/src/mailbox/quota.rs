use mestor_protocol::mailbox::{MAX_ENVELOPE_BYTES, MAX_PAGE_BYTES, MAX_PAGE_ITEMS, RETRY_SECONDS};

#[cfg(feature = "registration-qualification")]
pub(super) const MAX_OWNER_RECEIPTS: i64 = 4096;
#[cfg(feature = "registration-qualification")]
pub(super) const MAX_GLOBAL_RECEIPTS: i64 = 65_536;
#[cfg(feature = "registration-qualification")]
pub(super) const MAX_OWNER_GRANTS: i64 = 256;
#[cfg(feature = "registration-qualification")]
pub(super) const MAX_GLOBAL_GRANTS: i64 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub envelope_bytes: i64,
    pub queue_items: i64,
    pub mailbox_bytes: i64,
    pub global_bytes: i64,
    pub fetch_items: i64,
    pub fetch_bytes: i64,
    pub retention_seconds: i64,
    pub cleanup_items: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            envelope_bytes: MAX_ENVELOPE_BYTES as i64,
            queue_items: 1000,
            mailbox_bytes: 16 * 1024 * 1024,
            global_bytes: 1024 * 1024 * 1024,
            fetch_items: MAX_PAGE_ITEMS as i64,
            fetch_bytes: MAX_PAGE_BYTES as i64,
            retention_seconds: RETRY_SECONDS as i64,
            cleanup_items: 100,
        }
    }
}

impl Limits {
    pub(crate) fn valid(self) -> bool {
        let max = Self::default();
        (1..=max.envelope_bytes).contains(&self.envelope_bytes)
            && (1..=max.queue_items).contains(&self.queue_items)
            && (1..=max.mailbox_bytes).contains(&self.mailbox_bytes)
            && (1..=max.global_bytes).contains(&self.global_bytes)
            && (1..=max.fetch_items).contains(&self.fetch_items)
            && (max.envelope_bytes..=max.fetch_bytes).contains(&self.fetch_bytes)
            && (1..=max.retention_seconds).contains(&self.retention_seconds)
            && (1..=max.cleanup_items).contains(&self.cleanup_items)
    }
}

impl std::str::FromStr for Limits {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut values = value.split(',');
        let mut number = || values.next().ok_or(())?.parse::<i64>().map_err(|_| ());
        let limits = Self {
            envelope_bytes: number()?,
            queue_items: number()?,
            mailbox_bytes: number()?,
            global_bytes: number()?,
            fetch_items: number()?,
            fetch_bytes: number()?,
            retention_seconds: number()?,
            cleanup_items: number()?,
        };
        if values.next().is_some() || !limits.valid() {
            return Err(());
        }
        Ok(limits)
    }
}

#[cfg(feature = "registration-qualification")]
pub(super) fn available(
    tx: &rusqlite::Transaction<'_>,
    owner: &[u8; 16],
    scope: i64,
    added: i64,
    limits: Limits,
) -> Result<bool, crate::db::DbError> {
    if added > limits.envelope_bytes {
        return Ok(false);
    }
    let (bytes, receipts, invitation_bytes, invitation_receipts): (i64, i64, i64, i64) = tx.query_row(
        "SELECT queued_bytes, receipts, invitation_bytes, invitation_receipts FROM mailbox_totals WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    if added > limits.global_bytes.saturating_sub(bytes) || receipts >= MAX_GLOBAL_RECEIPTS {
        return Ok(false);
    }
    let (item_limit, byte_limit, receipt_limit) = if scope == 1 {
        if added > 16 * 1024
            || added > (4_i64 * 1024 * 1024).saturating_sub(invitation_bytes)
            || invitation_receipts >= 4096
        {
            return Ok(false);
        }
        (20, 256 * 1024, 256)
    } else {
        (limits.queue_items, limits.mailbox_bytes, MAX_OWNER_RECEIPTS)
    };
    let (items, bytes, receipts): (i64, i64, i64) = tx.query_row(
        "SELECT count(*), coalesce(sum(length(ciphertext)), 0),
                (SELECT count(*) FROM mailbox_entries WHERE owner = ?1 AND scope = ?2)
         FROM mailbox_entries WHERE owner = ?1 AND scope = ?2 AND ciphertext IS NOT NULL",
        rusqlite::params![owner, scope],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    Ok(items < item_limit && added <= byte_limit.saturating_sub(bytes) && receipts < receipt_limit)
}

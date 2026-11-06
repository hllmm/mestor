use mestor_service_channel::ServiceTrust;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;

/// Public QA bundle metadata only, never credentials. This prevents accidental
/// in-place downgrade/equal-revision replacement; it is not backup/OS rollback protection.
pub fn accept(path: &Path, trust: &ServiceTrust, bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > 36_864 {
        return Err("bundle-size");
    }
    let revision = i64::try_from(trust.revision()).map_err(|_| "revision-range")?;
    let mut db = Connection::open(path).map_err(|_| "revision-store")?;
    db.busy_timeout(std::time::Duration::from_secs(1))
        .map_err(|_| "revision-store")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS qa_trust (service TEXT PRIMARY KEY, revision INTEGER NOT NULL, bundle BLOB NOT NULL)")
        .map_err(|_|"revision-store")?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "revision-store")?;
    let service = format!("{}:{}", trust.hostname(), trust.port());
    let prior: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT revision,length(bundle),bundle FROM qa_trust WHERE service=?1",
            [&service],
            |row| {
                let length: i64 = row.get(1)?;
                if !(1..=36_864).contains(&length) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                Ok((row.get(0)?, row.get(2)?))
            },
        )
        .optional()
        .map_err(|_| "revision-store")?;
    if prior.is_none() {
        let count: i64 = tx
            .query_row("SELECT count(*) FROM qa_trust", [], |row| row.get(0))
            .map_err(|_| "revision-store")?;
        if count >= 32 {
            return Err("trust-store-capacity");
        }
    }
    if let Some((old, bundle)) = prior
        && (revision < old || (revision == old && bytes != bundle))
    {
        return Err("trust-downgrade-or-conflict");
    }
    tx.execute("INSERT INTO qa_trust(service,revision,bundle) VALUES (?1,?2,?3) ON CONFLICT(service) DO UPDATE SET revision=excluded.revision,bundle=excluded.bundle",
        params![service,revision,bytes]).map_err(|_|"revision-store")?;
    tx.commit().map_err(|_| "revision-store")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopening_rejects_downgrade_and_equal_revision_change_without_rewriting_high_water() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revision.sqlite");
        let first = include_bytes!("../../../service-channel/tests/fixtures/trust.json");
        let trust = ServiceTrust::from_json(first).unwrap();
        accept(&path, &trust, first).unwrap();
        let mut newer: serde_json::Value = serde_json::from_slice(first).unwrap();
        newer["revision"] = serde_json::json!(2);
        let second = serde_json::to_vec(&newer).unwrap();
        let trust2 = ServiceTrust::from_json(&second).unwrap();
        accept(&path, &trust2, &second).unwrap();
        assert!(accept(&path, &trust, first).is_err());
        let mut conflict = second.clone();
        conflict.push(b' ');
        assert!(accept(&path, &trust2, &conflict).is_err());
        accept(&path, &trust2, &second).unwrap();
    }
}

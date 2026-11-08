use crate::opaque::AuthError;
use mestor_protocol::{
    account::FlowId,
    registration::{BACKUP_BYTES, BACKUP_FORMAT},
};
use ring::{aead, hkdf};
use zeroize::Zeroizing;

const ALGORITHM: &aead::Algorithm = &aead::CHACHA20_POLY1305;

fn context(service: &[u8], account: FlowId, owner: &[u8; 32], revisions: [u64; 2]) -> Vec<u8> {
    let mut bytes = b"Mestor/identity-backup/v1\0".to_vec();
    bytes.extend_from_slice(service);
    bytes.extend_from_slice(account.as_bytes());
    bytes.extend_from_slice(owner);
    for revision in revisions {
        bytes.extend_from_slice(&revision.to_be_bytes());
    }
    bytes
}

fn wrap_key(export_key: &[u8], aad: &[u8]) -> Result<aead::LessSafeKey, AuthError> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"Mestor/identity-backup-wrap/v1\0");
    let extracted = salt.extract(export_key);
    let info = [aad];
    let key = extracted
        .expand(&info, ALGORITHM)
        .map_err(|_| AuthError::Backup)?;
    Ok(aead::LessSafeKey::new(aead::UnboundKey::from(key)))
}

fn seal(
    key: &aead::LessSafeKey,
    aad: &[u8],
    secret: &mut [u8; 32],
    destination: &mut [u8],
) -> Result<(), AuthError> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| AuthError::Entropy)?;
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            secret,
        )
        .map_err(|_| AuthError::Backup)?;
    destination[..12].copy_from_slice(&nonce);
    destination[12..44].copy_from_slice(secret);
    destination[44..].copy_from_slice(tag.as_ref());
    Ok(())
}

pub(super) fn encrypt(
    export_key: &[u8],
    service: &[u8],
    account: FlowId,
    owner: &[u8; 32],
    seed: &[u8; 32],
    revisions: [u64; 2],
) -> Result<Box<[u8; BACKUP_BYTES]>, AuthError> {
    let aad = context(service, account, owner, revisions);
    let mut data_key = Zeroizing::new([0; 32]);
    getrandom::fill(data_key.as_mut()).map_err(|_| AuthError::Entropy)?;
    let payload_key = aead::LessSafeKey::new(
        aead::UnboundKey::new(ALGORITHM, data_key.as_ref()).map_err(|_| AuthError::Backup)?,
    );
    let mut backup = Box::new([0; BACKUP_BYTES]);
    backup[0] = BACKUP_FORMAT;
    seal(
        &wrap_key(export_key, &aad)?,
        &aad,
        &mut data_key,
        &mut backup[1..61],
    )?;
    let mut payload = Zeroizing::new(*seed);
    seal(&payload_key, &aad, &mut payload, &mut backup[61..])?;
    Ok(backup)
}

pub(super) fn decrypt(
    export_key: &[u8],
    service: &[u8],
    account: FlowId,
    owner: &[u8; 32],
    backup: &[u8; BACKUP_BYTES],
    revisions: [u64; 2],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    fn open(
        key: &aead::LessSafeKey,
        aad: &[u8],
        chunk: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        let nonce =
            aead::Nonce::try_assume_unique_for_key(&chunk[..12]).map_err(|_| AuthError::Backup)?;
        let mut ciphertext = Zeroizing::new(chunk[12..].to_vec());
        let plain = key
            .open_in_place(nonce, aead::Aad::from(aad), &mut ciphertext)
            .map_err(|_| AuthError::Backup)?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(plain);
        Ok(secret)
    }
    if backup[0] != BACKUP_FORMAT || revisions.contains(&0) {
        return Err(AuthError::Backup);
    }
    let aad = context(service, account, owner, revisions);
    let data_key = open(&wrap_key(export_key, &aad)?, &aad, &backup[1..61])?;
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(ALGORITHM, data_key.as_ref()).map_err(|_| AuthError::Backup)?,
    );
    open(&key, &aad, &backup[61..])
}

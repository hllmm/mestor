//! Synthetic, host-only dependency characterization. This is not client storage.
//! Session records are unencrypted fixtures; identities/prekeys remain in memory.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use libsignal_protocol::*;
use rand09::{TryRngCore as _, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, params};

type Result<T = ()> = std::result::Result<T, SignalProtocolError>;

#[derive(Debug)]
struct DatabaseFailure(String);

impl std::fmt::Display for DatabaseFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "synthetic session database failure: {}", self.0)
    }
}

impl std::error::Error for DatabaseFailure {}

fn database_error(error: rusqlite::Error) -> SignalProtocolError {
    // rusqlite::Error may contain a non-UnwindSafe boxed error. Preserve its
    // diagnostic text in an owned fixture error that satisfies libsignal's bound.
    SignalProtocolError::for_application_callback("synthetic_session_store")(DatabaseFailure(
        error.to_string(),
    ))
}

struct SqliteSessions {
    db: Option<Connection>,
    path: PathBuf,
}

impl SqliteSessions {
    fn open(path: &Path) -> Self {
        let db = Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
                name TEXT NOT NULL, device INTEGER NOT NULL, record BLOB NOT NULL,
                PRIMARY KEY (name, device)
            );",
        )
        .unwrap();
        Self {
            db: Some(db),
            path: path.to_owned(),
        }
    }

    fn connection(&self) -> &Connection {
        self.db.as_ref().expect("synthetic database is open")
    }

    fn reopen(&mut self) {
        self.db
            .take()
            .unwrap()
            .close()
            .expect("close synthetic session database");
        self.db = Some(Connection::open(&self.path).unwrap());
    }

    fn raw(&self, address: &ProtocolAddress) -> Result<Option<Vec<u8>>> {
        self.connection()
            .query_row(
                "SELECT record FROM sessions WHERE name = ?1 AND device = ?2",
                params![address.name(), u32::from(address.device_id())],
                |row| row.get(0),
            )
            .optional()
            .map_err(database_error)
    }

    fn refuse_writes(&self, refuse: bool) {
        self.connection()
            .pragma_update(None, "query_only", refuse)
            .unwrap();
    }
}

#[async_trait(?Send)]
impl SessionStore for SqliteSessions {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        self.raw(address)?
            .map(|bytes| SessionRecord::deserialize(&bytes))
            .transpose()
    }

    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Result {
        let bytes = record.serialize()?;
        self.connection()
            .execute(
                "INSERT INTO sessions(name, device, record) VALUES (?1, ?2, ?3)
             ON CONFLICT(name, device) DO UPDATE SET record = excluded.record",
                params![address.name(), u32::from(address.device_id()), bytes],
            )
            .map_err(database_error)?;
        Ok(())
    }
}

struct Peer {
    address: ProtocolAddress,
    sessions: SqliteSessions,
    identity: InMemIdentityKeyStore,
    prekeys: InMemPreKeyStore,
    signed: InMemSignedPreKeyStore,
    kyber: InMemKyberPreKeyStore,
}

impl Peer {
    fn new(directory: &Path, name: &str, registration_id: u32) -> Self {
        let mut rng = OsRng.unwrap_err();
        Self {
            address: ProtocolAddress::new(name.to_owned(), DeviceId::new(1).unwrap()),
            sessions: SqliteSessions::open(&directory.join(format!("{name}.sqlite"))),
            identity: InMemIdentityKeyStore::new(
                IdentityKeyPair::generate(&mut rng),
                registration_id,
            ),
            prekeys: InMemPreKeyStore::new(),
            signed: InMemSignedPreKeyStore::new(),
            kyber: InMemKyberPreKeyStore::new(),
        }
    }

    async fn bundle(&mut self) -> Result<PreKeyBundle> {
        let mut rng = OsRng.unwrap_err();
        let identity = self.identity.get_identity_key_pair().await?;
        let prekey = KeyPair::generate(&mut rng);
        let signed = KeyPair::generate(&mut rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)?;
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut rng)?;
        let timestamp = Timestamp::from_epoch_millis(1_000);
        self.prekeys
            .save_pre_key(1.into(), &PreKeyRecord::new(1.into(), &prekey))
            .await?;
        self.signed
            .save_signed_pre_key(
                2.into(),
                &SignedPreKeyRecord::new(2.into(), timestamp, &signed, &signed_signature),
            )
            .await?;
        self.kyber
            .save_kyber_pre_key(
                3.into(),
                &KyberPreKeyRecord::new(3.into(), timestamp, &kyber, &kyber_signature),
            )
            .await?;
        PreKeyBundle::new(
            self.identity.get_local_registration_id().await?,
            self.address.device_id(),
            Some((1.into(), prekey.public_key)),
            2.into(),
            signed.public_key,
            signed_signature.to_vec(),
            3.into(),
            kyber.public_key,
            kyber_signature.to_vec(),
            *identity.identity_key(),
        )
    }

    async fn initiate(&mut self, remote: &ProtocolAddress, bundle: &PreKeyBundle) -> Result {
        initiate_session(
            remote,
            &self.address,
            &mut self.sessions,
            &mut self.identity,
            bundle,
            SystemTime::now(),
            &mut OsRng.unwrap_err(),
        )
        .await
    }

    async fn encrypt(
        &mut self,
        remote: &ProtocolAddress,
        text: &[u8],
    ) -> Result<CiphertextMessage> {
        message_encrypt(
            text,
            remote,
            &self.address,
            &mut self.sessions,
            &mut self.identity,
            SystemTime::now(),
            &mut OsRng.unwrap_err(),
        )
        .await
    }

    async fn decrypt(
        &mut self,
        remote: &ProtocolAddress,
        message: &CiphertextMessage,
    ) -> Result<Vec<u8>> {
        // Reparse transport bytes instead of sharing an upstream message object.
        let parsed = match message {
            CiphertextMessage::PreKeySignalMessage(_) => CiphertextMessage::PreKeySignalMessage(
                PreKeySignalMessage::try_from(message.serialize())?,
            ),
            CiphertextMessage::SignalMessage(_) => {
                CiphertextMessage::SignalMessage(SignalMessage::try_from(message.serialize())?)
            }
            _ => panic!("unexpected message type in two-party fixture"),
        };
        message_decrypt(
            &parsed,
            remote,
            &self.address,
            &mut self.sessions,
            &mut self.identity,
            &mut self.prekeys,
            &self.signed,
            &mut self.kyber,
            &mut OsRng.unwrap_err(),
        )
        .await
    }
}

struct Conversation {
    alice: Peer,
    bob: Peer,
    // Declared last so database connections close before the temporary directory.
    _directory: tempfile::TempDir,
}

impl Conversation {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let mut alice = Peer::new(directory.path(), "synthetic-alice", 101);
        let mut bob = Peer::new(directory.path(), "synthetic-bob", 202);
        // Explicit synthetic pins; this does not establish a network trust route.
        alice
            .identity
            .save_identity(
                &bob.address,
                bob.identity
                    .get_identity_key_pair()
                    .await
                    .unwrap()
                    .identity_key(),
            )
            .await
            .unwrap();
        bob.identity
            .save_identity(
                &alice.address,
                alice
                    .identity
                    .get_identity_key_pair()
                    .await
                    .unwrap()
                    .identity_key(),
            )
            .await
            .unwrap();
        let bundle = bob.bundle().await.unwrap();
        alice.initiate(&bob.address, &bundle).await.unwrap();
        Self {
            alice,
            bob,
            _directory: directory,
        }
    }

    async fn establish(&mut self) {
        let first = self
            .alice
            .encrypt(&self.bob.address, b"synthetic first message")
            .await
            .unwrap();
        assert!(matches!(first, CiphertextMessage::PreKeySignalMessage(_)));
        let plaintext = self.bob.decrypt(&self.alice.address, &first).await.unwrap();
        assert!(plaintext == b"synthetic first message");
        assert!(
            self.bob.prekeys.get_pre_key(1.into()).await.is_err(),
            "one-time EC key was not consumed"
        );
        let reply = self
            .bob
            .encrypt(&self.alice.address, b"synthetic reply")
            .await
            .unwrap();
        assert!(matches!(reply, CiphertextMessage::SignalMessage(_)));
        assert!(self.alice.decrypt(&self.bob.address, &reply).await.unwrap() == b"synthetic reply");
    }

    fn reopen_sessions(&mut self) {
        // Replace each connection only after closing it. Identity/prekey stores
        // deliberately remain in memory: this is session reload, not app restart.
        self.alice.sessions.reopen();
        self.bob.sessions.reopen();
    }
}

fn run(future: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future);
}

#[test]
fn bidirectional_text_and_serialized_sessions_survive_sqlite_reopen() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let before = conversation
            .alice
            .sessions
            .raw(&conversation.bob.address)
            .unwrap();
        assert!(before.is_some());
        conversation.reopen_sessions();
        assert!(
            before
                == conversation
                    .alice
                    .sessions
                    .raw(&conversation.bob.address)
                    .unwrap()
        );
        let outgoing = conversation
            .alice
            .encrypt(&conversation.bob.address, b"after reload")
            .await
            .unwrap();
        assert!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &outgoing)
                .await
                .unwrap()
                == b"after reload"
        );
        let reply = conversation
            .bob
            .encrypt(&conversation.alice.address, b"reply after reload")
            .await
            .unwrap();
        assert!(
            conversation
                .alice
                .decrypt(&conversation.bob.address, &reply)
                .await
                .unwrap()
                == b"reply after reload"
        );
    });
}

#[test]
fn delayed_out_of_order_messages_survive_skipped_key_reload() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let payloads = [
            b"message zero".as_slice(),
            b"message one",
            b"message two",
            b"message three",
        ];
        let mut messages = Vec::new();
        for payload in payloads {
            messages.push(
                conversation
                    .alice
                    .encrypt(&conversation.bob.address, payload)
                    .await
                    .unwrap(),
            );
        }
        for index in [3, 1, 0, 2] {
            conversation.reopen_sessions();
            let plaintext = conversation
                .bob
                .decrypt(&conversation.alice.address, &messages[index])
                .await
                .unwrap();
            assert!(plaintext == payloads[index]);
        }
    });
}

#[test]
fn replay_after_reload_is_rejected_without_saved_session_mutation() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let message = conversation
            .alice
            .encrypt(&conversation.bob.address, b"accept once")
            .await
            .unwrap();
        assert!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &message)
                .await
                .unwrap()
                == b"accept once"
        );
        conversation.reopen_sessions();
        let before = conversation
            .bob
            .sessions
            .raw(&conversation.alice.address)
            .unwrap();
        assert!(matches!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &message)
                .await,
            Err(SignalProtocolError::DuplicatedMessage(_, _))
        ));
        assert!(
            before
                == conversation
                    .bob
                    .sessions
                    .raw(&conversation.alice.address)
                    .unwrap()
        );
    });
}

#[test]
fn tampered_message_is_rejected_and_original_still_decrypts() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let message = conversation
            .alice
            .encrypt(&conversation.bob.address, b"authenticated text")
            .await
            .unwrap();
        let mut tampered = message.serialize().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        let tampered =
            CiphertextMessage::SignalMessage(SignalMessage::try_from(tampered.as_slice()).unwrap());
        let before = conversation
            .bob
            .sessions
            .raw(&conversation.alice.address)
            .unwrap();
        assert!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &tampered)
                .await
                .is_err()
        );
        assert!(
            before
                == conversation
                    .bob
                    .sessions
                    .raw(&conversation.alice.address)
                    .unwrap()
        );
        conversation.reopen_sessions();
        assert!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &message)
                .await
                .unwrap()
                == b"authenticated text"
        );
    });
}

#[test]
fn changed_identity_bundle_is_rejected_without_replacing_pin_or_session() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let other_directory = tempfile::tempdir().unwrap();
        let mut imposter = Peer::new(other_directory.path(), "synthetic-bob", 303);
        let bundle = imposter.bundle().await.unwrap();
        let before = conversation
            .alice
            .sessions
            .raw(&conversation.bob.address)
            .unwrap();
        let pinned = conversation
            .alice
            .identity
            .get_identity(&conversation.bob.address)
            .await
            .unwrap();
        assert!(matches!(
            conversation
                .alice
                .initiate(&conversation.bob.address, &bundle)
                .await,
            Err(SignalProtocolError::UntrustedIdentity(_))
        ));
        assert!(
            pinned
                == conversation
                    .alice
                    .identity
                    .get_identity(&conversation.bob.address)
                    .await
                    .unwrap()
        );
        assert!(
            before
                == conversation
                    .alice
                    .sessions
                    .raw(&conversation.bob.address)
                    .unwrap()
        );
    });
}

#[test]
fn failed_send_session_write_returns_error_and_preserves_saved_ratchet() {
    run(async {
        let mut conversation = Conversation::new().await;
        conversation.establish().await;
        let before = conversation
            .alice
            .sessions
            .raw(&conversation.bob.address)
            .unwrap();
        conversation.alice.sessions.refuse_writes(true);
        assert!(matches!(
            conversation
                .alice
                .encrypt(&conversation.bob.address, b"retry after write error")
                .await,
            Err(SignalProtocolError::ApplicationCallbackError(_, _))
        ));
        assert!(
            before
                == conversation
                    .alice
                    .sessions
                    .raw(&conversation.bob.address)
                    .unwrap()
        );
        conversation.alice.sessions.refuse_writes(false);
        conversation.reopen_sessions();
        let retry = conversation
            .alice
            .encrypt(&conversation.bob.address, b"retry after write error")
            .await
            .unwrap();
        assert!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &retry)
                .await
                .unwrap()
                == b"retry after write error"
        );
    });
}

#[test]
fn upstream_prekey_receive_can_consume_keys_when_session_write_fails() {
    run(async {
        let mut conversation = Conversation::new().await;
        let first = conversation
            .alice
            .encrypt(&conversation.bob.address, b"synthetic prekey failure")
            .await
            .unwrap();
        assert!(conversation.bob.prekeys.get_pre_key(1.into()).await.is_ok());
        conversation.bob.sessions.refuse_writes(true);
        assert!(matches!(
            conversation
                .bob
                .decrypt(&conversation.alice.address, &first)
                .await,
            Err(SignalProtocolError::ApplicationCallbackError(_, _))
        ));
        assert!(
            conversation
                .bob
                .sessions
                .raw(&conversation.alice.address)
                .unwrap()
                .is_none()
        );
        // Characterize an upstream limitation, NOT successful application rollback:
        // session write failure does not undo the other store callbacks.
        assert!(
            conversation
                .bob
                .prekeys
                .get_pre_key(1.into())
                .await
                .is_err()
        );
    });
}

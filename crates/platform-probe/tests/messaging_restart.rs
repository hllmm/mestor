#![cfg(all(windows, feature = "messaging-qualification"))]

#[path = "../../service-channel/tests/support/mod.rs"]
mod tls;

use libsignal_protocol::IdentityKeyPair;
use mestor_authentication::opaque::QualificationSetup;
use mestor_contacts::{Identity, Store as Contacts};
use mestor_messaging::{DeliveryStatus, Messaging, PendingSend, claimed_bundle};
use mestor_protocol::{
    account::FlowId,
    contact::messaging_key_proof,
    mailbox::{Capability, Delivery, MailboxRequest, MailboxResponse, Receipt},
};
use mestor_server::{
    config::Config, db::Database, registration::RegistrationService, serve_tls_with_registration,
};
use mestor_service_channel::{
    ClientEndpoint, MailboxConnection, MailboxConnector, MailboxFailure, ServerEndpoint,
    VerifiedChannel,
};
use rand09::{SeedableRng, rngs::StdRng};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::{Connection, params};
use std::{
    fs,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

const ALICE_TEXT: &str = "R2 synthetic Alice text 🧪 06af618255f2";
const BOB_TEXT: &str = "R2 synthetic Bob text 🔐 12e48c07d93a";

fn sqlite_artifacts(path: &Path) -> Vec<Vec<u8>> {
    let mut artifacts = vec![fs::read(path).unwrap()];
    assert!(artifacts[0].starts_with(b"SQLite format 3\0"));
    for extension in ["sqlite-wal", "sqlite-shm", "sqlite-journal"] {
        match fs::read(path.with_extension(extension)) {
            Ok(bytes) => artifacts.push(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("could not inspect SQLite sidecar: {error}"),
        }
    }
    artifacts
}

fn contains(bytes: &[u8], value: &[u8]) -> bool {
    bytes.windows(value.len()).any(|window| window == value)
}

fn assert_protected(path: &Path, extra_secrets: &[&[u8]]) {
    for artifact in sqlite_artifacts(path) {
        for secret in [ALICE_TEXT.as_bytes(), BOB_TEXT.as_bytes()]
            .into_iter()
            .chain(extra_secrets.iter().copied())
        {
            assert!(
                !contains(&artifact, secret),
                "plaintext canary in SQLite artifact"
            );
        }
    }
}

fn id(number: u8) -> FlowId {
    FlowId::new([number; 16]).unwrap()
}

fn cap(number: u8) -> Capability {
    Capability::new([number; 32]).unwrap()
}

struct Connector {
    endpoint: ClientEndpoint,
    address: SocketAddr,
}

impl MailboxConnector for Connector {
    type Stream = TcpStream;

    async fn connect(&self) -> Result<VerifiedChannel<TcpStream>, MailboxFailure> {
        let socket = TcpStream::connect(self.address)
            .await
            .map_err(|_| MailboxFailure::Offline)?;
        self.endpoint
            .connect(socket)
            .await
            .map_err(|_| MailboxFailure::Trust)
    }
}

struct Server {
    connector: Connector,
    database: Arc<Database>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<mestor_server::ServerReport>>,
}

impl Server {
    async fn start(path: &Path, setup: &[u8]) -> Self {
        let setup = QualificationSetup::read_record(setup).unwrap();
        let trust = tls::parse(&tls::record(&setup.public_key()));
        let endpoint = ServerEndpoint::new(trust.clone(), tls::CERT, tls::KEY).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let database = Arc::new(Database::open(path.to_path_buf(), 8).unwrap());
        let service = RegistrationService::new(database.clone(), setup);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve_tls_with_registration(
            listener,
            Config::default(),
            endpoint,
            service,
            async {
                let _ = stopped.await;
            },
        ));
        Self {
            connector: Connector {
                endpoint: ClientEndpoint::new(trust).unwrap(),
                address,
            },
            database,
            stop,
            task,
        }
    }

    fn mailbox(&self) -> MailboxConnection<Connector> {
        MailboxConnection::new(Connector {
            endpoint: self.connector.endpoint.clone(),
            address: self.connector.address,
        })
    }

    async fn seed(&self, now: u64) {
        self.database.transaction(move |tx| {
            for number in [1u8, 2] {
                let owner = id(number);
                let route = id(number + 10);
                tx.execute("INSERT INTO accounts(account_id, created_at) VALUES (?1, ?2)", params![owner.as_bytes(), now as i64])?;
                tx.execute(
                    "INSERT INTO device_authorizations(account_id, generation, device_public_key, authorized_at)
                     VALUES (?1, 1, ?2, ?3)", params![owner.as_bytes(), [number; 32], now as i64],
                )?;
                tx.execute("INSERT INTO mailbox_contacts(owner, contact) VALUES (?1, ?2)", params![owner.as_bytes(), route.as_bytes()])?;
                for (scope, capability) in [(2, cap(number + 10)), (3, cap(number + 20)), (4, cap(number + 30))] {
                    let route = if scope == 2 { *route.as_bytes() } else { [0; 16] };
                    tx.execute(
                        "INSERT INTO mailbox_capabilities(digest, owner, generation, scope, contact)
                         VALUES (?1, ?2, 1, ?3, ?4)", params![capability.digest(), owner.as_bytes(), scope, route],
                    )?;
                }
            }
            Ok(())
        }).await.unwrap();
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let database = Arc::try_unwrap(self.database).ok().unwrap();
        database.close().unwrap();
    }
}

fn certify(service: &[u8; 64], number: u8) -> (Identity, IdentityKeyPair) {
    let mut rng = StdRng::from_seed([number; 32]);
    let pair = IdentityKeyPair::generate(&mut rng);
    let signer = Ed25519KeyPair::from_seed_unchecked(&[number; 32]).unwrap();
    let encoded = pair.identity_key().serialize();
    let key = encoded.as_ref().try_into().unwrap();
    let proof = signer.sign(&messaging_key_proof(service, id(number), 1, &key));
    let identity = Identity::verify(
        service,
        id(number),
        signer.public_key().as_ref().try_into().unwrap(),
        1,
        key,
        proof.as_ref().try_into().unwrap(),
    )
    .unwrap();
    (identity, pair)
}

fn client(
    path: &Path,
    service: [u8; 64],
    local: &(Identity, IdentityKeyPair),
    peer: &Identity,
) -> Messaging {
    let key = [local.0.account().as_bytes()[0]; 32];
    let _contacts = Contacts::open(path, service, local.0.account(), &key).unwrap();
    let db = Connection::open(path).unwrap();
    let remote_key = peer.messaging_key().serialize();
    let cert = peer.certificate();
    db.execute(
        "INSERT INTO contacts(peer, ownership_key, messaging_key, generation, authorization, state)
         VALUES (?1, ?2, ?3, ?4, ?5, 4)",
        params![
            peer.account().as_bytes(),
            peer.owner_key(),
            remote_key.as_ref(),
            peer.generation() as i64,
            &cert[89..]
        ],
    )
    .unwrap();
    Messaging::open(path, service, local.0.clone(), &key, Some(local.1)).unwrap()
}

async fn upload(
    connection: &mut MailboxConnection<Connector>,
    owner: u8,
    send: &PendingSend,
) -> Receipt {
    let MailboxResponse::Submitted(receipt) = connection
        .request(MailboxRequest::Submit {
            capability: cap(owner + 10),
            submission: send.message,
            created_at: send.created_at,
            envelope: send.envelope.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("expected upload receipt")
    };
    receipt
}

async fn fetch(connection: &mut MailboxConnection<Connector>, owner: u8) -> Delivery {
    let MailboxResponse::Page(page) = connection
        .request(MailboxRequest::Fetch {
            capability: cap(owner + 20),
            after: 0,
        })
        .await
        .unwrap()
    else {
        panic!("expected mailbox page")
    };
    assert_eq!(page.items().len(), 1);
    page.items()[0].clone()
}

#[tokio::test]
async fn two_offline_signal_peers_resume_messages_and_receipts_after_live_server_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let server_path = tmp.path().join("server.sqlite");
    let (_, setup) = QualificationSetup::generate_record().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let server = Server::start(&server_path, &setup).await;
    server.seed(now).await;
    let mut service = [0; 64];
    service[..62].copy_from_slice(tls::HOST.as_bytes());
    service[62..].copy_from_slice(&9847u16.to_be_bytes());
    let a = certify(&service, 1);
    let b = certify(&service, 2);
    let path_a = tmp.path().join("a.sqlite");
    let path_b = tmp.path().join("b.sqlite");
    let (mut alice, mut bob) = (
        client(&path_a, service, &a, &b.0),
        client(&path_b, service, &b, &a.0),
    );

    let sent_at = now - 4 * 86_400;
    let pub_a = alice.reserve_publication(id(51), sent_at).await.unwrap();
    let pub_b = bob.reserve_publication(id(52), sent_at).await.unwrap();
    alice
        .initiate(&b.0, &claimed_bundle(&pub_b.bundle, &b.0).unwrap(), sent_at)
        .await
        .unwrap();
    bob.initiate(&a.0, &claimed_bundle(&pub_a.bundle, &a.0).unwrap(), sent_at)
        .await
        .unwrap();
    alice
        .queue_text(&b.0, id(61), ALICE_TEXT, sent_at)
        .await
        .unwrap();
    bob.queue_text(&a.0, id(62), BOB_TEXT, sent_at)
        .await
        .unwrap();
    let send_a = alice.pending_sends(&b.0).unwrap().remove(0);
    let send_b = bob.pending_sends(&a.0).unwrap().remove(0);
    let (mut left, mut right) = (server.mailbox(), server.mailbox());
    let (upload_a, upload_b) = tokio::join!(
        upload(&mut left, 2, &send_a),
        upload(&mut right, 1, &send_b)
    );
    bob.record_uploaded(send_b.message, &upload_b).unwrap();
    let private_a = a.1.private_key().serialize();
    let private_b = b.1.private_key().serialize();
    let keys = [private_a.as_slice(), private_b.as_slice()];
    for (path, send) in [(&path_a, &send_a), (&path_b, &send_b)] {
        assert_protected(path, &keys);
        let bytes = send.envelope.as_bytes();
        assert!(!contains(bytes, ALICE_TEXT.as_bytes()));
        assert!(!contains(bytes, BOB_TEXT.as_bytes()));
    }
    let wal = fs::read(server_path.with_extension("sqlite-wal")).unwrap();
    // Positive control for the live WAL while both messages remain unacknowledged.
    assert!(contains(&wal, send_a.envelope.as_bytes()));
    assert!(contains(&wal, send_b.envelope.as_bytes()));
    assert_protected(
        &server_path,
        &[
            &private_a,
            &private_b,
            cap(11).as_bytes(),
            cap(12).as_bytes(),
        ],
    );
    // Preserve Alice's outbox as if the upload response had been lost.
    drop((left, right, alice, bob));
    server.stop().await;

    let server = Server::start(&server_path, &setup).await;
    let mut alice = Messaging::open(&path_a, service, a.0.clone(), &[1; 32], None).unwrap();
    let mut bob = Messaging::open(&path_b, service, b.0.clone(), &[2; 32], None).unwrap();
    let (mut left, mut right) = (server.mailbox(), server.mailbox());
    let retry = alice.pending_sends(&b.0).unwrap().remove(0);
    assert_eq!(retry, send_a);
    assert_eq!(upload(&mut left, 2, &retry).await, upload_a);
    alice.record_uploaded(retry.message, &upload_a).unwrap();
    let (for_a, for_b) = tokio::join!(fetch(&mut left, 1), fetch(&mut right, 2));
    assert_eq!(for_a.receipt, upload_b);
    assert_eq!(for_b.receipt, upload_a);
    assert!(alice.receive_at(&b.0, &for_a, now).await.unwrap().inserted);
    let first = bob.receive_at(&a.0, &for_b, now).await.unwrap();
    assert!(first.inserted);
    assert!(!bob.receive_at(&a.0, &for_b, now).await.unwrap().inserted);
    let history = bob.history_page(id(1), None).unwrap();
    assert_eq!(
        alice.text(id(2), id(62), false).unwrap().unwrap().as_str(),
        BOB_TEXT
    );
    assert_eq!(
        bob.text(id(1), id(61), false).unwrap().unwrap().as_str(),
        ALICE_TEXT
    );
    assert_protected(&path_a, &keys);
    assert_protected(&path_b, &keys);
    assert_eq!(history.iter().filter(|line| !line.outgoing).count(), 1);
    assert_eq!(history.iter().filter(|line| line.outgoing).count(), 1);
    assert_eq!(
        alice.delivery_status(id(2), id(61)).unwrap(),
        Some(DeliveryStatus::Queued)
    );
    assert_eq!(
        right
            .request(MailboxRequest::Ack {
                capability: cap(32),
                sequence: first.ack.sequence,
                digest: first.ack.digest,
            })
            .await,
        Ok(MailboxResponse::Acked)
    );
    bob.confirm_ack(first.ack).unwrap();
    let ack_a = alice.pending_acks().unwrap().remove(0);
    assert_eq!(
        left.request(MailboxRequest::Ack {
            capability: cap(31),
            sequence: ack_a.sequence,
            digest: ack_a.digest,
        })
        .await,
        Ok(MailboxResponse::Acked)
    );
    alice.confirm_ack(ack_a).unwrap();
    let to_a = bob.pending_receipts(&a.0).unwrap().remove(0);
    let to_b = alice.pending_receipts(&b.0).unwrap().remove(0);
    tokio::join!(upload(&mut right, 1, &to_a), upload(&mut left, 2, &to_b));
    let (for_a, for_b) = tokio::join!(fetch(&mut left, 1), fetch(&mut right, 2));
    alice.receive_at(&b.0, &for_a, now).await.unwrap();
    bob.receive_at(&a.0, &for_b, now).await.unwrap();
    assert_eq!(
        alice.delivery_status(id(2), id(61)).unwrap(),
        Some(DeliveryStatus::Delivered)
    );
    assert_eq!(
        bob.delivery_status(id(1), id(62)).unwrap(),
        Some(DeliveryStatus::Delivered)
    );
    drop((left, right));
    server.stop().await;
}

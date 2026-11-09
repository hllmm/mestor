use super::*;
use libsignal_protocol::IdentityKeyPair;
use mestor_protocol::contact::messaging_key_proof;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rusqlite::functions::FunctionFlags;
use std::{fs, path::PathBuf, process::Command};

const SERVICE: [u8; 64] = [42; 64];
const NOW: u64 = 1_700_000_000;
const TEXT: &str = "M3 synthetic storage canary, with emoji 🦀";
const CRASH: i32 = 73;

fn id(n: u8) -> FlowId {
    FlowId::new([n; 16]).unwrap()
}

struct Fixture {
    pair: IdentityKeyPair,
    identity: Identity,
    number: u8,
    proof: [u8; 64],
}

impl Fixture {
    fn new(number: u8) -> Self {
        Self::with_generation(number, 1, number, number)
    }

    fn with_generation(number: u8, generation: u64, key_seed: u8, owner_seed: u8) -> Self {
        let mut rng = StdRng::from_seed([key_seed; 32]);
        let pair = IdentityKeyPair::generate(&mut rng);
        let signer = Ed25519KeyPair::from_seed_unchecked(&[owner_seed; 32]).unwrap();
        let messaging = pair.identity_key().serialize();
        let key = messaging.as_ref().try_into().unwrap();
        let proof = signer.sign(&messaging_key_proof(&SERVICE, id(number), generation, &key));
        let identity = Identity::verify(
            &SERVICE,
            id(number),
            signer.public_key().as_ref().try_into().unwrap(),
            generation,
            key,
            proof.as_ref().try_into().unwrap(),
        )
        .unwrap();
        Self {
            pair,
            identity,
            number,
            proof: proof.as_ref().try_into().unwrap(),
        }
    }

    fn path(&self, root: &Path) -> PathBuf {
        root.join(format!("{}.db", self.number))
    }

    fn provision(&self, root: &Path, peer: &Self) -> Messaging {
        let path = self.path(root);
        let contacts =
            Contacts::open(&path, SERVICE, self.identity.account(), &[self.number; 32]).unwrap();
        drop(contacts);
        // Accepted relationships are inputs from the M2 contact workflow.
        let db = Connection::open(&path).unwrap();
        let peer_key = peer.identity.messaging_key().serialize();
        db.execute(
            "INSERT INTO contacts(peer, ownership_key, messaging_key, generation, authorization, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 4)",
            params![peer.identity.account().as_bytes(), peer.identity.owner_key(), peer_key.as_ref(), positive(peer.identity.generation()).unwrap(), peer.proof],
        ).unwrap();
        Messaging::open(
            &path,
            SERVICE,
            self.identity.clone(),
            &[self.number; 32],
            Some(self.pair),
        )
        .unwrap()
    }

    fn reopen(&self, root: &Path) -> Messaging {
        Messaging::open(
            &self.path(root),
            SERVICE,
            self.identity.clone(),
            &[self.number; 32],
            None,
        )
        .unwrap()
    }
}

fn link(who: &Fixture, secret: u8) -> mestor_contacts::InviteLink {
    use mestor_protocol::{contact::invitation_link_proof, mailbox::Capability};

    let signer = Ed25519KeyPair::from_seed_unchecked(&[who.number; 32]).unwrap();
    let key = who.identity.messaging_key().serialize();
    let capability = Capability::new([secret; 32]).unwrap();
    let route = id(secret);
    let expires = NOW + 3600;
    let message = invitation_link_proof(
        &SERVICE,
        who.identity.account(),
        who.identity.generation(),
        key.as_ref().try_into().unwrap(),
        route,
        &capability,
        expires,
    );
    mestor_contacts::InviteLink::new(
        &SERVICE,
        who.identity.clone(),
        route,
        capability,
        expires,
        signer.sign(&message).as_ref().try_into().unwrap(),
        NOW,
    )
    .unwrap()
}

fn delivery(sequence: u64, envelope: Envelope) -> Delivery {
    Delivery {
        receipt: Receipt {
            sequence,
            digest: envelope.digest(),
            expires_at: NOW + 600,
        },
        envelope,
    }
}

fn abrupt_exit(store: &Messaging, operation: &str, table: &str) {
    store
        .db
        .create_scalar_function(
            "mestor_test_exit",
            0,
            FunctionFlags::SQLITE_UTF8,
            |_| -> rusqlite::Result<i64> { std::process::exit(CRASH) },
        )
        .unwrap();
    store
        .db
        .execute_batch(&format!(
            "CREATE TEMP TRIGGER test_crash BEFORE {operation} ON {table}
         BEGIN SELECT mestor_test_exit(); END;"
        ))
        .unwrap();
}

#[tokio::test]
async fn crash_child() {
    let Ok(case) = std::env::var("MESTOR_M3_CRASH_CASE") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os("MESTOR_M3_CRASH_ROOT").unwrap());
    let a = Fixture::new(1);
    let b = Fixture::new(2);
    match case.as_str() {
        "outbox" | "sent_commit" => {
            let mut alice = a.reopen(&root);
            if case == "outbox" {
                abrupt_exit(&alice, "INSERT", "messaging_outbox");
            }
            alice
                .queue_text(&b.identity, id(31), TEXT, NOW)
                .await
                .unwrap();
        }
        "history" | "ack_row" | "received_commit" => {
            let mut bob = b.reopen(&root);
            match case.as_str() {
                "history" => abrupt_exit(&bob, "INSERT", "messaging_history"),
                "ack_row" => abrupt_exit(&bob, "INSERT", "messaging_deliveries"),
                _ => {}
            }
            let envelope = Envelope::new(fs::read(root.join("upload.bin")).unwrap()).unwrap();
            bob.receive_at(&a.identity, &delivery(1, envelope), NOW)
                .await
                .unwrap();
        }
        "upload_receipt" | "upload_receipt_commit" => {
            let alice = a.reopen(&root);
            if case == "upload_receipt" {
                abrupt_exit(&alice, "UPDATE", "messaging_outbox");
            }
            let envelope = Envelope::new(fs::read(root.join("upload.bin")).unwrap()).unwrap();
            alice
                .record_uploaded(id(31), &delivery(1, envelope).receipt)
                .unwrap();
        }
        "ack_receipt" | "ack_receipt_commit" => {
            let bob = b.reopen(&root);
            if case == "ack_receipt" {
                abrupt_exit(&bob, "UPDATE", "messaging_deliveries");
            }
            let ack = bob.pending_acks().unwrap().remove(0);
            bob.confirm_ack(ack).unwrap();
        }
        _ => panic!("unknown crash fixture"),
    }
    std::process::exit(CRASH);
}

fn crash(root: &Path, case: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "store::tests::crash_child"])
        .env("MESTOR_M3_CRASH_CASE", case)
        .env("MESTOR_M3_CRASH_ROOT", root)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(CRASH),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn saved_session(store: &Messaging) -> Vec<u8> {
    store
        .db
        .query_row(
            "SELECT record FROM messaging_signal WHERE kind = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[tokio::test]
async fn disk_full_rolls_back_the_ratchet_and_allows_the_same_message_to_retry() {
    let temp = tempfile::tempdir().unwrap();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(temp.path(), &b), b.provision(temp.path(), &a));
    let bundle = bob.reserve_publication(id(20), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&bundle.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();

    let session = saved_session(&alice);
    let previous_limit = alice
        .db
        .pragma_query_value(None, "max_page_count", |row| row.get::<_, i64>(0))
        .unwrap();
    let pages = alice
        .db
        .pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))
        .unwrap();
    let limit = alice
        .db
        .pragma_update_and_check(None, "max_page_count", pages, |row| row.get::<_, i64>(0))
        .unwrap();
    assert_eq!(limit, pages);

    let message = id(31);
    let text = "x".repeat(crate::MAX_TEXT_BYTES);
    assert_eq!(
        alice.queue_text(&b.identity, message, &text, NOW).await,
        Err(Error::Storage)
    );
    assert_eq!(saved_session(&alice), session);
    assert!(alice.pending_sends(&b.identity).unwrap().is_empty());
    assert!(alice.text(id(2), message, true).unwrap().is_none());

    alice
        .db
        .pragma_update(None, "max_page_count", previous_limit)
        .unwrap();
    assert_eq!(
        alice.queue_text(&b.identity, message, &text, NOW).await,
        Ok(SendState::Pending)
    );
    let sent = alice.pending_sends(&b.identity).unwrap().remove(0);
    let packet = delivery(1, sent.envelope);
    assert!(
        bob.receive_at(&a.identity, &packet, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(
        bob.text(id(1), message, false).unwrap().unwrap().as_str(),
        text
    );
}

#[tokio::test]
async fn process_exit_keeps_ratchet_prekeys_history_and_retry_records_atomic() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let bundle = bob.reserve_publication(id(20), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&bundle.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    let session = saved_session(&alice);
    drop(alice);
    drop(bob);

    crash(root, "outbox");
    let alice = a.reopen(root);
    assert_eq!(saved_session(&alice), session);
    assert!(alice.pending_sends(&b.identity).unwrap().is_empty());
    assert!(alice.text(id(2), id(31), true).unwrap().is_none());
    drop(alice);

    crash(root, "sent_commit");
    let mut alice = a.reopen(root);
    let sent = alice.pending_sends(&b.identity).unwrap().remove(0);
    assert_eq!(sent.message, id(31));
    assert_eq!(sent.created_at, NOW);
    assert_eq!(
        alice.queue_text(&b.identity, id(31), TEXT, NOW + 1).await,
        Ok(SendState::Pending)
    );
    assert_eq!(
        alice
            .queue_text(&b.identity, id(31), "changed", NOW + 1)
            .await,
        Err(Error::Conflict)
    );
    assert_eq!(
        alice.pending_sends(&b.identity).unwrap().as_slice(),
        std::slice::from_ref(&sent)
    );
    assert_ne!(saved_session(&alice), session);
    fs::write(root.join("upload.bin"), sent.envelope.as_bytes()).unwrap();
    let packet = delivery(1, sent.envelope);
    let mut wrong = packet.receipt.clone();
    wrong.digest[0] ^= 1;
    assert_eq!(alice.record_uploaded(id(31), &wrong), Err(Error::Conflict));
    crash(root, "upload_receipt");
    assert_eq!(
        alice.pending_sends(&b.identity).unwrap()[0].envelope,
        packet.envelope
    );
    crash(root, "upload_receipt_commit");
    alice.record_uploaded(id(31), &packet.receipt).unwrap();
    assert!(alice.pending_sends(&b.identity).unwrap().is_empty());
    assert_eq!(
        alice.queue_text(&b.identity, id(31), TEXT, NOW + 2).await,
        Ok(SendState::Submitted)
    );

    for stage in ["history", "ack_row"] {
        crash(root, stage);
        let mut bob = b.reopen(root);
        assert!(bob.pending_acks().unwrap().is_empty());
        assert!(bob.text(id(1), id(31), false).unwrap().is_none());
        let still_available = bob.reserve_publication(id(20), NOW).await.unwrap();
        assert_eq!(still_available, bundle);
    }

    crash(root, "received_commit");
    let mut bob = b.reopen(root);
    assert_eq!(
        bob.text(id(1), id(31), false).unwrap().unwrap().as_str(),
        TEXT
    );
    assert!(matches!(
        bob.reserve_publication(id(20), NOW).await,
        Err(Error::PrekeyUsed)
    ));
    let before = saved_session(&bob);
    let replay = bob.receive_at(&a.identity, &packet, NOW).await.unwrap();
    assert!(!replay.inserted);
    assert_eq!(bob.pending_acks().unwrap(), [replay.ack]);
    crash(root, "ack_receipt");
    assert_eq!(bob.pending_acks().unwrap(), [replay.ack]);
    crash(root, "ack_receipt_commit");
    assert!(bob.pending_acks().unwrap().is_empty());
    drop(bob);
    let mut bob = b.reopen(root);
    assert_eq!(
        bob.receive_at(&a.identity, &packet, NOW).await.unwrap(),
        replay
    );
    assert_eq!(saved_session(&bob), before);
    assert_eq!(bob.pending_acks().unwrap(), [replay.ack]);
    let copied = delivery(2, packet.envelope.clone());
    assert!(
        !bob.receive_at(&a.identity, &copied, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(saved_session(&bob), before);

    for name in [
        "1.db",
        "2.db",
        "1.db-journal",
        "2.db-journal",
        "1.db-wal",
        "2.db-wal",
    ] {
        if let Ok(raw) = fs::read(root.join(name)) {
            assert!(
                !raw.windows(TEXT.len())
                    .any(|bytes| bytes == TEXT.as_bytes())
            );
            let seed = b.pair.private_key().serialize();
            assert!(!raw.windows(seed.len()).any(|bytes| bytes == seed));
        }
    }
    assert!(matches!(
        Messaging::open(&b.path(root), SERVICE, b.identity.clone(), &[99; 32], None),
        Err(Error::Protection)
    ));
}

#[tokio::test]
async fn offline_crossed_initiations_and_reordered_text_survive_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let to_b = bob.reserve_publication(id(40), NOW).await.unwrap();
    let to_a = alice.reserve_publication(id(41), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&to_b.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    bob.initiate(
        &a.identity,
        &crate::claimed_bundle(&to_a.bundle, &a.identity).unwrap(),
        NOW,
    )
    .await
    .unwrap();
    alice
        .queue_text(&b.identity, id(50), "first", NOW)
        .await
        .unwrap();
    alice
        .queue_text(&b.identity, id(51), "second", NOW)
        .await
        .unwrap();
    bob.queue_text(&a.identity, id(52), "crossed", NOW)
        .await
        .unwrap();
    let to_b = alice.pending_sends(&b.identity).unwrap();
    let to_a = bob.pending_sends(&a.identity).unwrap().remove(0);
    drop(alice);
    drop(bob);
    let mut bob = b.reopen(root);
    let mut tampered = to_b[1].envelope.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    let invalid = delivery(7, Envelope::new(tampered).unwrap());
    assert!(bob.receive_at(&a.identity, &invalid, NOW).await.is_err());
    assert!(bob.pending_acks().unwrap().is_empty());
    let late = delivery(8, to_b[1].envelope.clone());
    assert!(
        bob.receive_at(&a.identity, &late, NOW)
            .await
            .unwrap()
            .inserted
    );
    drop(bob);
    let (mut alice, mut bob) = (a.reopen(root), b.reopen(root));
    assert!(
        bob.receive_at(&a.identity, &delivery(9, to_b[0].envelope.clone()), NOW)
            .await
            .unwrap()
            .inserted
    );
    assert!(
        alice
            .receive_at(&b.identity, &delivery(10, to_a.envelope), NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(
        bob.text(id(1), id(50), false).unwrap().unwrap().as_str(),
        "first"
    );
    assert_eq!(
        bob.text(id(1), id(51), false).unwrap().unwrap().as_str(),
        "second"
    );

    let contacts = Contacts::open(&a.path(root), SERVICE, id(1), &[1; 32]).unwrap();
    drop(contacts);
    alice
        .db
        .execute("UPDATE contacts SET state = 7", [])
        .unwrap();
    assert_eq!(
        alice.queue_text(&b.identity, id(53), "blocked", NOW).await,
        Err(Error::Identity)
    );
    assert_eq!(alice.pending_sends(&b.identity), Err(Error::Identity));
}

#[tokio::test]
async fn prekey_pool_limits_issuance_and_retries_existing_bundle() {
    let temp = tempfile::tempdir().unwrap();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let mut bob = b.provision(temp.path(), &a);
    let first = bob.reserve_publication(id(1), NOW).await.unwrap();
    for n in 2..=128 {
        let next = bob.reserve_publication(id(n), NOW).await.unwrap();
        assert_ne!(first.bundle.id(), next.bundle.id());
    }
    assert!(matches!(
        bob.reserve_publication(id(129), NOW).await,
        Err(Error::Capacity)
    ));
    drop(bob);
    let mut bob = b.reopen(temp.path());
    let retry = bob.reserve_publication(id(1), NOW + 1).await.unwrap();
    assert_eq!(retry, first);
    let later = NOW + 3 * mestor_protocol::mailbox::RETRY_SECONDS + 300;
    let next = bob.reserve_publication(id(129), later).await.unwrap();
    assert!(next.bundle.id() > first.bundle.id());
    assert!(matches!(
        bob.reserve_publication(id(1), later).await,
        Err(Error::PrekeyUsed)
    ));
}

#[tokio::test]
async fn mailbox_acks_and_authenticated_receipts_advance_distinct_states() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let publication = bob.reserve_publication(id(60), NOW).await.unwrap();
    let bundle = crate::claimed_bundle(&publication.bundle, &b.identity).unwrap();
    alice.initiate(&b.identity, &bundle, NOW).await.unwrap();
    let message = id(61);
    let status = |alice: &Messaging| alice.delivery_status(id(2), message).unwrap().unwrap();
    alice
        .queue_text(&b.identity, message, TEXT, NOW)
        .await
        .unwrap();
    assert_eq!(status(&alice), DeliveryStatus::Sending);
    let send = alice.pending_sends(&b.identity).unwrap().remove(0);
    let offline = NOW + 4 * 24 * 60 * 60;
    let mut packet = delivery(1, send.envelope);
    packet.receipt.expires_at = offline + 100;
    alice
        .record_uploaded(send.message, &packet.receipt)
        .unwrap();
    assert_eq!(status(&alice), DeliveryStatus::Queued);

    let before = bob.mailbox_access().unwrap();
    assert!(
        bob.receive_at(&a.identity, &packet, offline)
            .await
            .unwrap()
            .inserted
    );
    assert!(!bob.mark_read(&a.identity, message, offline).await.unwrap());
    let ack = bob.pending_acks().unwrap().remove(0);
    bob.confirm_ack(ack).unwrap();
    assert_eq!(status(&alice), DeliveryStatus::Queued);
    drop(bob);
    bob = b.reopen(root);
    assert_eq!(bob.mailbox_access().unwrap(), before);
    assert!(
        !bob.receive_at(&a.identity, &packet, offline)
            .await
            .unwrap()
            .inserted
    );
    let receipts = bob.pending_receipts(&a.identity).unwrap();
    assert_eq!(receipts.len(), 1);
    let mut received_receipt = delivery(2, receipts[0].envelope.clone());
    received_receipt.receipt.expires_at = offline + 200;
    assert!(
        !alice
            .receive_at(&b.identity, &received_receipt, offline)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(status(&alice), DeliveryStatus::Delivered);
    assert!(alice.pending_receipts(&b.identity).unwrap().is_empty());
    assert_eq!(alice.pending_acks().unwrap()[0].sequence, 2);
    bob.record_receipt_uploaded(receipts[0].message, &received_receipt.receipt)
        .unwrap();

    bob.set_read_receipts(true).unwrap();
    assert!(bob.mark_read(&a.identity, message, offline).await.unwrap());
    assert!(!bob.mark_read(&a.identity, message, offline).await.unwrap());
    let read = bob.pending_receipts(&a.identity).unwrap().remove(0);
    alice
        .receive_at(&b.identity, &delivery(3, read.envelope), offline)
        .await
        .unwrap();
    bob.set_read_receipts(false).unwrap();
    assert!(bob.pending_receipts(&a.identity).unwrap().is_empty());
    assert!(!bob.mark_read(&a.identity, message, offline).await.unwrap());
    assert_eq!(status(&alice), DeliveryStatus::Read);
    drop(alice);
    let mut alice = a.reopen(root);
    assert_eq!(status(&alice), DeliveryStatus::Read);
    assert!(
        !alice
            .receive_at(&b.identity, &received_receipt, offline)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(status(&alice), DeliveryStatus::Read);
    assert!(alice.pending_receipts(&b.identity).unwrap().is_empty());
}

#[tokio::test]
async fn expired_outbox_stops_retries_without_losing_history() {
    let temp = tempfile::tempdir().unwrap();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(temp.path(), &b), b.provision(temp.path(), &a));
    let publication = bob.reserve_publication(id(60), NOW).await.unwrap();
    let bundle = crate::claimed_bundle(&publication.bundle, &b.identity).unwrap();
    alice.initiate(&b.identity, &bundle, NOW).await.unwrap();
    let message = id(61);
    alice
        .queue_text(&b.identity, message, TEXT, NOW)
        .await
        .unwrap();
    let expires = NOW + mestor_protocol::mailbox::RETRY_SECONDS;
    alice.expire_pending(expires).unwrap();
    assert!(alice.pending_sends(&b.identity).unwrap().is_empty());
    assert_eq!(
        alice.delivery_status(id(2), message).unwrap(),
        Some(DeliveryStatus::Expired)
    );
    assert_eq!(
        alice.queue_text(&b.identity, message, TEXT, expires).await,
        Ok(SendState::Expired)
    );
    assert_eq!(
        alice.text(id(2), message, true).unwrap().unwrap().as_str(),
        TEXT
    );
}

#[path = "sync_tests.rs"]
mod sync_tests;

#[tokio::test]
async fn exchanged_links_drive_durable_invitation_and_chat_removal() {
    use crate::InvitationSubmit;
    use mestor_contacts::{Action, Invitation, State};
    use mestor_protocol::mailbox::MailboxResponse;

    let root = tempfile::tempdir().unwrap();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let contacts_a = Contacts::open(&a.path(root.path()), SERVICE, id(1), &[1; 32]).unwrap();
    let contacts_b = Contacts::open(&b.path(root.path()), SERVICE, id(2), &[2; 32]).unwrap();
    let mut alice = Messaging::open(
        &a.path(root.path()),
        SERVICE,
        a.identity.clone(),
        &[1; 32],
        Some(a.pair),
    )
    .unwrap();
    let mut bob = Messaging::open(
        &b.path(root.path()),
        SERVICE,
        b.identity.clone(),
        &[2; 32],
        Some(b.pair),
    )
    .unwrap();
    let (alice_link, bob_link) = (link(&a, 20), link(&b, 21));
    alice
        .remember_introduction(&contacts_a, &bob_link.encode(), NOW)
        .unwrap();
    bob.remember_introduction(&contacts_b, &alice_link.encode(), NOW)
        .unwrap();

    let invitation_a = alice_link.encode();
    let invitation_b = bob_link.encode();
    for path in [a.path(root.path()), b.path(root.path())] {
        let database = fs::read(path).unwrap();
        assert!(database.starts_with(b"SQLite format 3\0"));
        for secret in [
            invitation_a.as_bytes(),
            invitation_b.as_bytes(),
            alice_link.capability().as_bytes(),
            bob_link.capability().as_bytes(),
        ] {
            assert!(
                !database
                    .windows(secret.len())
                    .any(|window| window == secret),
                "invitation canary in protected client database"
            );
        }
    }

    let claim = alice
        .prepare_invitation_claim(&contacts_a, &b.identity, id(30))
        .await
        .unwrap();
    drop(alice);
    alice = a.reopen(root.path());
    assert_eq!(
        Messaging::saved_identity(&a.path(root.path()), &SERVICE, id(1)).unwrap(),
        Some(a.identity.clone())
    );
    assert_eq!(
        alice
            .prepare_invitation_claim(&contacts_a, &b.identity, id(31))
            .await
            .unwrap(),
        claim
    );
    let publication = bob.reserve_publication(id(40), NOW).await.unwrap();
    let bundle = crate::claimed_bundle(&publication.bundle, &b.identity).unwrap();
    alice
        .initiate_invitation(&contacts_a, &b.identity, &bundle, NOW)
        .await
        .unwrap();
    let request = id(50);
    let reply = alice.invitation_capability(id(2), request, 1).unwrap();
    let invite = |sender, recipient, action| Invitation {
        request,
        sender: id(sender),
        recipient: id(recipient),
        expires_at: NOW + 3000,
        action,
    };
    let submit = |submission, capability| InvitationSubmit {
        submission: id(submission),
        capability,
        now: NOW,
        managed: Some(&MailboxResponse::Managed),
    };
    let outbound = invite(1, 2, Action::Request(reply.clone()));
    alice
        .queue_invitation(
            &contacts_a,
            &b.identity,
            &outbound,
            submit(51, bob_link.capability()),
        )
        .await
        .unwrap();
    let pending = alice.pending_invitations(NOW).unwrap().remove(0);
    drop(alice);
    alice = a.reopen(root.path());
    assert_eq!(
        alice.pending_invitations(NOW).unwrap()[0].envelope,
        pending.envelope
    );
    let bearer = reply.as_bytes();
    assert!(
        !pending
            .envelope
            .as_bytes()
            .windows(bearer.len())
            .any(|window| window == bearer)
    );
    let request_packet = delivery(1, pending.envelope);
    assert!(
        bob.receive_invitation(&contacts_b, &a.identity, &request_packet, NOW)
            .await
            .unwrap()
    );
    drop(bob);
    bob = b.reopen(root.path());
    assert!(
        !bob.receive_invitation(&contacts_b, &a.identity, &request_packet, NOW)
            .await
            .unwrap()
    );
    assert_eq!(
        contacts_b.incoming_requests(NOW).unwrap()[0].request,
        request
    );
    assert_eq!(bob.pending_acks().unwrap()[0].sequence, 1);
    bob.confirm_ack(bob.pending_acks().unwrap()[0]).unwrap();
    assert_eq!(
        contacts_b.reply_capability(id(1), request, NOW).unwrap(),
        Some(reply.clone())
    );

    let to_b = bob.invitation_capability(id(1), request, 2).unwrap();
    bob.queue_invitation(
        &contacts_b,
        &a.identity,
        &invite(2, 1, Action::Accept(to_b.clone())),
        submit(52, &reply),
    )
    .await
    .unwrap();
    let accepted = bob.pending_invitations(NOW).unwrap().remove(0);
    let accept_packet = delivery(2, accepted.envelope);
    bob.invitation_uploaded(accepted.submission, &accept_packet.receipt)
        .unwrap();
    alice
        .receive_invitation(&contacts_a, &b.identity, &accept_packet, NOW)
        .await
        .unwrap();
    assert_eq!(contacts_a.confirmations(NOW).unwrap()[0].request, request);
    let to_a = alice.invitation_capability(id(2), request, 3).unwrap();
    alice
        .queue_invitation(
            &contacts_a,
            &b.identity,
            &invite(1, 2, Action::Confirm(to_a.clone())),
            submit(53, bob_link.capability()),
        )
        .await
        .unwrap();
    let confirmed = alice
        .pending_invitations(NOW)
        .unwrap()
        .into_iter()
        .find(|item| item.submission == id(53))
        .unwrap();
    bob.receive_invitation(
        &contacts_b,
        &a.identity,
        &delivery(3, confirmed.envelope),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        contacts_a.submission_capability(id(2)).unwrap(),
        Some(to_b.clone())
    );
    assert_eq!(contacts_b.submission_capability(id(1)).unwrap(), Some(to_a));

    alice
        .queue_text(&b.identity, id(55), "hello from the chat store", NOW)
        .await
        .unwrap();
    let text = alice.pending_sends(&b.identity).unwrap().remove(0);
    let text_packet = delivery(4, text.envelope);
    assert!(
        bob.receive_at(&a.identity, &text_packet, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(
        bob.history_page(id(1), None).unwrap()[0].text.as_str(),
        "hello from the chat store"
    );
    assert!(bob.erase_text(id(1), id(55), false).unwrap());
    drop(bob);
    bob = b.reopen(root.path());
    assert!(
        !bob.receive_at(&a.identity, &text_packet, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert!(bob.history_page(id(1), None).unwrap().is_empty());
    assert!(bob.text(id(1), id(55), false).unwrap().is_none());

    let remove = Invitation {
        request: id(56),
        sender: id(1),
        recipient: id(2),
        expires_at: NOW + 3600,
        action: Action::Remove,
    };
    alice
        .queue_invitation(
            &contacts_a,
            &b.identity,
            &remove,
            InvitationSubmit {
                submission: id(57),
                capability: &to_b,
                now: NOW,
                managed: None,
            },
        )
        .await
        .unwrap();
    let pending = alice
        .pending_invitations(NOW)
        .unwrap()
        .into_iter()
        .find(|item| item.submission == id(57))
        .unwrap();
    assert!(
        bob.receive_removal(
            &contacts_b,
            &a.identity,
            &delivery(5, pending.envelope),
            NOW
        )
        .await
        .unwrap()
    );
    assert_eq!(
        contacts_b.contact(id(1)).unwrap().unwrap().state,
        State::Removed
    );
    assert_eq!(
        contacts_a.contact(id(2)).unwrap().unwrap().state,
        State::Removed
    );
    assert_eq!(contacts_b.pending_fences().unwrap().len(), 1);
}

#[tokio::test]
async fn replacement_fences_old_sessions_and_retries_the_original_logical_message() {
    use mestor_contacts::{Action, Invitation, State};
    use mestor_protocol::mailbox::{MailboxResponse, RETRY_SECONDS};

    let original = tempfile::tempdir().unwrap();
    let replacement = tempfile::tempdir().unwrap();
    let (a, old, new) = (
        Fixture::new(1),
        Fixture::new(2),
        Fixture::with_generation(2, 2, 3, 2),
    );
    let mut alice = a.provision(original.path(), &old);
    let mut old_bob = old.provision(original.path(), &a);
    let contacts_a = Contacts::open(&a.path(original.path()), SERVICE, id(1), &[1; 32]).unwrap();
    let publication = old_bob.reserve_publication(id(20), NOW).await.unwrap();
    alice
        .initiate(
            &old.identity,
            &crate::claimed_bundle(&publication.bundle, &old.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    let old_session = saved_session(&alice);
    for number in 30..=33 {
        alice
            .queue_text(&old.identity, id(number), TEXT, NOW)
            .await
            .unwrap();
    }
    let mut pending = alice.pending_sends(&old.identity).unwrap();
    let old_envelope = pending.remove(0).envelope;
    let mut expiring = delivery(
        1,
        pending
            .iter()
            .find(|item| item.message == id(32))
            .unwrap()
            .envelope
            .clone(),
    );
    expiring.receipt.expires_at = NOW + 4;
    alice.record_uploaded(id(32), &expiring.receipt).unwrap();
    assert!(alice.erase_text(id(2), id(31), true).unwrap());

    for unauthorized in [
        Fixture::with_generation(2, 2, 3, 9),
        Fixture::with_generation(2, 1, 3, 2),
        Fixture::with_generation(2, 2, 2, 2),
    ] {
        assert_eq!(
            alice.adopt_recovered_peer(&contacts_a, id(2), &unauthorized.identity, NOW + 1),
            Err(Error::Identity)
        );
    }
    assert_eq!(alice.pending_sends(&old.identity).unwrap().len(), 3);
    assert!(
        alice
            .adopt_recovered_peer(&contacts_a, id(2), &new.identity, NOW + 1)
            .unwrap()
    );
    assert!(
        !alice
            .adopt_recovered_peer(&contacts_a, id(2), &new.identity, NOW + 1)
            .unwrap()
    );
    assert_eq!(
        alice.adopt_recovered_peer(&contacts_a, id(2), &old.identity, NOW + 1),
        Err(Error::Identity)
    );
    assert_eq!(alice.pending_sends(&old.identity), Err(Error::Identity));
    assert_eq!(
        alice.record_uploaded(id(30), &delivery(2, old_envelope.clone()).receipt),
        Err(Error::Conflict)
    );
    assert_eq!(contacts_a.submission_capability(id(2)).unwrap(), None);
    assert!(
        contacts_a
            .contact(id(2))
            .unwrap()
            .unwrap()
            .reconnect_required
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(30), id(40), NOW + 1)
            .await,
        Err(Error::Identity)
    );
    let signal_sessions: i64 = alice
        .db
        .query_row(
            "SELECT count(*) FROM messaging_signal WHERE kind = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(signal_sessions, 0);

    let path = new.path(replacement.path());
    let contacts_b = Contacts::open(&path, SERVICE, id(2), &[2; 32]).unwrap();
    let mut bob = Messaging::open(
        &path,
        SERVICE,
        new.identity.clone(),
        &[2; 32],
        Some(new.pair),
    )
    .unwrap();
    let (alice_link, bob_link) = (link(&a, 21), link(&new, 22));
    alice
        .remember_introduction(&contacts_a, &bob_link.encode(), NOW + 2)
        .unwrap();
    bob.remember_introduction(&contacts_b, &alice_link.encode(), NOW + 2)
        .unwrap();
    let publication = bob.reserve_publication(id(23), NOW + 2).await.unwrap();
    let bundle = crate::claimed_bundle(&publication.bundle, &new.identity).unwrap();
    alice
        .initiate_invitation(&contacts_a, &new.identity, &bundle, NOW + 2)
        .await
        .unwrap();
    assert_ne!(saved_session(&alice), old_session);
    let request = id(24);
    let invite = |sender, recipient, action| Invitation {
        request,
        sender: id(sender),
        recipient: id(recipient),
        expires_at: NOW + 3000,
        action,
    };
    let submit = |submission, capability| crate::InvitationSubmit {
        submission: id(submission),
        capability,
        now: NOW + 2,
        managed: Some(&MailboxResponse::Managed),
    };
    let reply = alice.invitation_capability(id(2), request, 1).unwrap();
    alice
        .queue_invitation(
            &contacts_a,
            &new.identity,
            &invite(1, 2, Action::Request(reply.clone())),
            submit(25, bob_link.capability()),
        )
        .await
        .unwrap();
    let item = alice.pending_invitations(NOW + 2).unwrap().remove(0);
    let packet = delivery(10, item.envelope);
    alice
        .invitation_uploaded(item.submission, &packet.receipt)
        .unwrap();
    bob.receive_invitation(&contacts_b, &a.identity, &packet, NOW + 2)
        .await
        .unwrap();

    let to_b = bob.invitation_capability(id(1), request, 2).unwrap();
    bob.queue_invitation(
        &contacts_b,
        &a.identity,
        &invite(2, 1, Action::Accept(to_b.clone())),
        submit(26, &reply),
    )
    .await
    .unwrap();
    let item = bob.pending_invitations(NOW + 2).unwrap().remove(0);
    let packet = delivery(11, item.envelope);
    bob.invitation_uploaded(item.submission, &packet.receipt)
        .unwrap();
    alice
        .receive_invitation(&contacts_a, &new.identity, &packet, NOW + 2)
        .await
        .unwrap();

    let to_a = alice.invitation_capability(id(2), request, 3).unwrap();
    alice
        .queue_invitation(
            &contacts_a,
            &new.identity,
            &invite(1, 2, Action::Confirm(to_a)),
            submit(27, bob_link.capability()),
        )
        .await
        .unwrap();
    let item = alice.pending_invitations(NOW + 2).unwrap().remove(0);
    bob.receive_invitation(
        &contacts_b,
        &a.identity,
        &delivery(12, item.envelope),
        NOW + 2,
    )
    .await
    .unwrap();
    assert_eq!(
        contacts_a.contact(id(2)).unwrap().unwrap().state,
        State::Accepted
    );
    assert_eq!(contacts_a.submission_capability(id(2)).unwrap(), Some(to_b));

    assert_eq!(
        alice.recovery_candidates(id(2), None, NOW + 5).unwrap(),
        vec![id(33), id(30)]
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(31), id(41), NOW + 5)
            .await,
        Ok(RecoveryOutcome::HistoryUnavailable)
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(32), id(41), NOW + 5)
            .await,
        Ok(RecoveryOutcome::Expired)
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(90), id(41), NOW + 5)
            .await,
        Ok(RecoveryOutcome::HistoryUnavailable)
    );
    alice.set_recovery_enabled(false).unwrap();
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(30), id(40), NOW + 5)
            .await,
        Ok(RecoveryOutcome::Disabled)
    );
    alice.set_recovery_enabled(true).unwrap();
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(30), id(40), NOW + 5)
            .await,
        Ok(RecoveryOutcome::Queued(id(40)))
    );
    let send = alice.pending_sends(&new.identity).unwrap().remove(0);
    assert_eq!(send.message, id(40));
    assert_eq!(send.created_at, NOW);
    assert_ne!(send.envelope, old_envelope);
    drop(alice);
    alice = a.reopen(original.path());
    assert_eq!(
        alice.pending_sends(&new.identity).unwrap(),
        vec![send.clone()]
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(30), id(42), NOW + 6)
            .await,
        Ok(RecoveryOutcome::AlreadyQueued(id(40)))
    );
    assert!(
        bob.receive_at(&a.identity, &delivery(13, old_envelope), NOW + 6)
            .await
            .is_err()
    );

    let mut packet = delivery(14, send.envelope);
    let received = bob.receive_at(&a.identity, &packet, NOW + 6).await.unwrap();
    assert!(received.inserted);
    assert_eq!(received.message, id(30));
    assert_eq!(
        alice.record_uploaded(id(30), &packet.receipt),
        Err(Error::Conflict)
    );
    alice.record_uploaded(id(40), &packet.receipt).unwrap();
    packet.receipt.sequence = 15;
    let received = bob.receive_at(&a.identity, &packet, NOW + 6).await.unwrap();
    assert!(!received.inserted);
    assert_eq!(received.message, id(30));
    let history = bob.history_page(id(1), None).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].message, id(30));
    assert_eq!(history[0].text.as_str(), TEXT);
    // Even a newly encrypted attempt for the same logical message cannot
    // restore locally erased text or create a second history row.
    assert!(bob.erase_text(id(1), id(30), false).unwrap());
    let tx = alice.db.unchecked_transaction().unwrap();
    let records = Records {
        tx: &tx,
        protection: &alice.protection,
    };
    let mut data = Vec::new();
    data.extend_from_slice(&new.identity.generation().to_be_bytes());
    data.extend_from_slice(id(44).as_bytes());
    data.extend_from_slice(&(NOW + 600).to_be_bytes());
    data.extend_from_slice(TEXT.as_bytes());
    let body = encode_body(recovery::DOMAIN, id(30), id(1), id(2), &data);
    let duplicate = seal_envelope(
        records,
        &SERVICE,
        &a.identity,
        &new.identity,
        NOW + 6,
        &body,
    )
    .await
    .unwrap();
    tx.commit().unwrap();
    let received = bob
        .receive_at(&a.identity, &delivery(17, duplicate), NOW + 6)
        .await
        .unwrap();
    assert!(!received.inserted);
    assert_eq!(received.message, id(30));
    assert!(bob.history_page(id(1), None).unwrap().is_empty());

    let receipt = bob.pending_receipts(&a.identity).unwrap().remove(0);
    alice
        .receive_at(&new.identity, &delivery(16, receipt.envelope), NOW + 6)
        .await
        .unwrap();
    assert_eq!(
        alice.delivery_status(id(2), id(30)).unwrap(),
        Some(DeliveryStatus::Delivered)
    );
    assert_eq!(
        alice
            .resend_after_recovery(&new.identity, id(33), id(43), NOW + 7)
            .await,
        Ok(RecoveryOutcome::Queued(id(43)))
    );
    alice.expire_pending(NOW + RETRY_SECONDS).unwrap();
    assert!(alice.pending_sends(&new.identity).unwrap().is_empty());
}

#[tokio::test]
async fn healthy_archive_keeps_ratchet_and_pending_work_across_restart() {
    use mestor_protocol::handoff::HandoffOffer;

    let root = tempfile::tempdir().unwrap();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root.path(), &b), b.provision(root.path(), &a));
    let bundle = bob.reserve_publication(id(50), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&bundle.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    alice
        .queue_text(&b.identity, id(30), TEXT, NOW)
        .await
        .unwrap();
    let old = alice.pending_sends(&b.identity).unwrap().remove(0);
    let packet = delivery(1, old.envelope);
    bob.receive_at(&a.identity, &packet, NOW).await.unwrap();
    alice.record_uploaded(id(30), &packet.receipt).unwrap();
    bob.queue_text(&a.identity, id(31), "the other direction", NOW)
        .await
        .unwrap();
    let incoming = delivery(
        2,
        bob.pending_sends(&a.identity).unwrap().remove(0).envelope,
    );
    alice.receive_at(&b.identity, &incoming, NOW).await.unwrap();
    let previous_reader = alice.mailbox_access().unwrap();
    alice
        .queue_text(&b.identity, id(32), "queued before handoff", NOW)
        .await
        .unwrap();
    let old_ack = alice.pending_acks().unwrap();
    let outgoing = alice.pending_sends(&b.identity).unwrap();
    let destination_key = [77; 32];
    let destination_device = [88; 32];
    let mut offer = HandoffOffer {
        account: id(1),
        operation: id(53),
        source_generation: 1,
        destination_device,
        destination_encryption: Messaging::handoff_encryption_key(&destination_key).unwrap(),
        expires_at: NOW + 86400,
        ownership_proof: [0; 64],
    };
    let owner = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    offer.ownership_proof = owner
        .sign(&offer.ownership_message(&SERVICE))
        .as_ref()
        .try_into()
        .unwrap();
    let source = a.path(root.path());
    let archive = root.path().join("transfer.mht");
    let destination = root.path().join("installed.sqlite");
    let digest = Messaging::export_handoff(
        &source,
        &SERVICE,
        &a.identity,
        &[1; 32],
        &offer,
        &archive,
        NOW,
    )
    .unwrap();
    assert_eq!(alice.ensure_active(), Err(Error::Frozen));
    assert!(
        alice
            .queue_text(&b.identity, id(33), "must stay frozen", NOW)
            .await
            .is_err()
    );
    drop(alice);
    assert!(matches!(
        Messaging::open(&source, SERVICE, a.identity.clone(), &[1; 32], None),
        Err(Error::Frozen)
    ));
    assert_eq!(
        Messaging::frozen_handoff(&source)
            .unwrap()
            .unwrap()
            .operation,
        offer.operation
    );
    assert_eq!(
        Messaging::export_handoff(
            &source,
            &SERVICE,
            &a.identity,
            &[1; 32],
            &offer,
            &archive,
            NOW + 1
        )
        .unwrap(),
        digest
    );
    assert!(
        Messaging::install_handoff(
            &archive,
            &destination,
            &SERVICE,
            id(1),
            (a.identity.owner_key(), &destination_device),
            &[76; 32],
            NOW + 1
        )
        .is_err()
    );
    assert!(!destination.exists());
    let damaged = root.path().join("damaged.mht");
    let mut bytes = fs::read(&archive).unwrap();
    assert!(
        !bytes
            .windows(TEXT.len())
            .any(|window| window == TEXT.as_bytes())
    );
    bytes[500] ^= 1;
    fs::write(&damaged, bytes).unwrap();
    assert!(
        Messaging::install_handoff(
            &damaged,
            &destination,
            &SERVICE,
            id(1),
            (a.identity.owner_key(), &destination_device),
            &destination_key,
            NOW + 1
        )
        .is_err()
    );
    assert!(!destination.exists());
    let installed = Messaging::install_handoff(
        &archive,
        &destination,
        &SERVICE,
        id(1),
        (a.identity.owner_key(), &destination_device),
        &destination_key,
        NOW + 1,
    )
    .unwrap();
    assert_eq!(installed.archive_digest, digest);
    assert_eq!(
        Messaging::staged_handoff(&destination).unwrap(),
        Some(installed)
    );
    assert_eq!(
        Messaging::install_handoff(
            &archive,
            &destination,
            &SERVICE,
            id(1),
            (a.identity.owner_key(), &destination_device),
            &destination_key,
            NOW + 2
        )
        .unwrap(),
        installed
    );
    assert!(Messaging::handoff_storage_key(&destination, &SERVICE, &a.identity, &[1; 32]).is_err());
    let key = Messaging::handoff_storage_key(&destination, &SERVICE, &a.identity, &destination_key)
        .unwrap();
    let contacts = Contacts::open(&destination, SERVICE, id(1), &key).unwrap();
    assert_eq!(
        contacts.peer_identity(id(2)).unwrap(),
        Some(b.identity.clone())
    );
    let mut restored =
        Messaging::open(&destination, SERVICE, a.identity.clone(), &key, None).unwrap();
    assert_eq!(restored.pending_sends(&b.identity).unwrap(), outgoing);
    assert_eq!(restored.pending_acks().unwrap(), old_ack);
    assert_eq!(restored.history_page(id(2), None).unwrap().len(), 3);
    assert_ne!(restored.mailbox_access().unwrap(), previous_reader);
    let pending = delivery(3, outgoing[0].envelope.clone());
    assert!(
        bob.receive_at(&a.identity, &pending, NOW + 2)
            .await
            .unwrap()
            .inserted
    );
    assert!(
        !bob.receive_at(&a.identity, &pending, NOW + 2)
            .await
            .unwrap()
            .inserted
    );
    restored
        .record_uploaded(outgoing[0].message, &pending.receipt)
        .unwrap();
    restored
        .queue_text(
            &b.identity,
            id(33),
            "new message on the same ratchet",
            NOW + 3,
        )
        .await
        .unwrap();
    let next = restored.pending_sends(&b.identity).unwrap().remove(0);
    assert!(
        bob.receive_at(&a.identity, &delivery(4, next.envelope), NOW + 3)
            .await
            .unwrap()
            .inserted
    );
    Messaging::cancel_handoff(&source, &offer).unwrap();
    assert!(a.reopen(root.path()).ensure_active().is_ok());
}

#[tokio::test]
async fn notification_checkpoint_survives_reopen_and_ignores_replay() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let bundle = bob.reserve_publication(id(55), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&bundle.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(bob.pending_notification().unwrap(), None);

    alice
        .queue_text(&b.identity, id(56), TEXT, NOW)
        .await
        .unwrap();
    assert_eq!(alice.pending_notification().unwrap(), None);
    let first = delivery(
        1,
        alice.pending_sends(&b.identity).unwrap().remove(0).envelope,
    );
    bob.receive_at(&a.identity, &first, NOW).await.unwrap();
    let checkpoint = bob.pending_notification().unwrap().unwrap();
    drop(bob);
    let mut bob = b.reopen(root);
    assert_eq!(bob.pending_notification().unwrap(), Some(checkpoint));
    let mut duplicate = first;
    duplicate.receipt.sequence = 2;
    assert!(
        !bob.receive_at(&a.identity, &duplicate, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(bob.pending_notification().unwrap(), Some(checkpoint));

    alice
        .queue_text(&b.identity, id(57), "another message", NOW)
        .await
        .unwrap();
    let second = delivery(
        3,
        alice.pending_sends(&b.identity).unwrap().remove(1).envelope,
    );
    bob.receive_at(&a.identity, &second, NOW).await.unwrap();
    let latest = bob.pending_notification().unwrap().unwrap();
    assert_eq!(latest, checkpoint + 1);
    bob.handle_notification(checkpoint).unwrap();
    assert_eq!(bob.pending_notification().unwrap(), Some(latest));
    bob.handle_notification(latest).unwrap();
    assert_eq!(bob.pending_notification().unwrap(), None);
    assert!(
        !bob.receive_at(&a.identity, &second, NOW)
            .await
            .unwrap()
            .inserted
    );
    assert_eq!(bob.pending_notification().unwrap(), None);

    let receipt = bob.pending_receipts(&a.identity).unwrap().remove(0);
    alice
        .receive_at(&b.identity, &delivery(4, receipt.envelope), NOW)
        .await
        .unwrap();
    assert_eq!(alice.pending_notification().unwrap(), None);
}

use super::*;
use crate::sync::{MailboxAccess, MailboxTransport, SyncError, Synchronizer};
use mestor_protocol::{
    error::ErrorCode,
    mailbox::{Capability, MailboxRequest, MailboxResponse, Page, RETRY_SECONDS},
};
use mestor_service_channel::MailboxFailure;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Submit,
    Fetch,
    Ack,
    Quota,
}

#[derive(Default)]
struct State {
    boxes: Vec<BoxFixture>,
    lost: Option<Fault>,
    next: u64,
}

struct BoxFixture {
    access: MailboxAccess,
    write: Capability,
    entries: Vec<Entry>,
}

struct Entry {
    id: FlowId,
    delivery: Delivery,
    acked: bool,
}

#[derive(Clone)]
struct Network(Rc<RefCell<State>>);

impl MailboxTransport for Network {
    async fn request(
        &mut self,
        request: MailboxRequest,
    ) -> Result<MailboxResponse, MailboxFailure> {
        let mut state = self.0.borrow_mut();
        let unavailable = MailboxFailure::Server(ErrorCode::MailboxUnavailable);
        let (kind, response) = match request {
            MailboxRequest::Submit {
                capability,
                submission,
                created_at,
                envelope,
            } => {
                if state.lost == Some(Fault::Quota) {
                    state.lost = None;
                    return Err(MailboxFailure::Server(ErrorCode::MailboxQuota));
                }
                state.next += 1;
                let sequence = state.next;
                let target = state
                    .boxes
                    .iter_mut()
                    .find(|mailbox| mailbox.write == capability)
                    .ok_or(unavailable)?;
                if let Some(entry) = target.entries.iter().find(|entry| entry.id == submission) {
                    assert_eq!(entry.delivery.envelope, envelope);
                    assert_eq!(
                        entry.delivery.receipt.expires_at,
                        created_at + RETRY_SECONDS
                    );
                    (
                        Fault::Submit,
                        MailboxResponse::Submitted(entry.delivery.receipt.clone()),
                    )
                } else {
                    let packet = Delivery {
                        receipt: Receipt {
                            sequence,
                            digest: envelope.digest(),
                            expires_at: created_at + RETRY_SECONDS,
                        },
                        envelope,
                    };
                    let receipt = packet.receipt.clone();
                    target.entries.push(Entry {
                        id: submission,
                        delivery: packet,
                        acked: false,
                    });
                    (Fault::Submit, MailboxResponse::Submitted(receipt))
                }
            }
            MailboxRequest::Fetch { capability, after } => {
                let target = state
                    .boxes
                    .iter()
                    .find(|mailbox| mailbox.access.fetch == capability)
                    .ok_or(unavailable)?;
                let mut items: Vec<_> = target
                    .entries
                    .iter()
                    .filter(|entry| !entry.acked && entry.delivery.receipt.sequence > after)
                    .take(2)
                    .map(|entry| entry.delivery.clone())
                    .collect();
                let more = items.len() > 1;
                items.truncate(1);
                (
                    Fault::Fetch,
                    MailboxResponse::Page(Page::new(items, more).unwrap()),
                )
            }
            MailboxRequest::Ack {
                capability,
                sequence,
                digest,
            } => {
                let target = state
                    .boxes
                    .iter_mut()
                    .find(|mailbox| mailbox.access.ack == capability)
                    .ok_or(unavailable)?;
                let entry = target
                    .entries
                    .iter_mut()
                    .find(|entry| {
                        entry.delivery.receipt.sequence == sequence
                            && entry.delivery.receipt.digest == digest
                    })
                    .ok_or(unavailable)?;
                entry.acked = true;
                (Fault::Ack, MailboxResponse::Acked)
            }
            _ => return Err(MailboxFailure::Protocol),
        };
        if state.lost == Some(kind) {
            state.lost = None;
            Err(MailboxFailure::Offline)
        } else {
            Ok(response)
        }
    }
}

// Seed the accepted-contact grant with the same authenticated at-rest record
// used by the contact store. Contact establishment has its own M2 workflow tests.
fn install_peer_capability(store: &Messaging, local: u8, peer: u8, capability: &Capability) {
    let mut context = Sha256::new();
    context.update(b"Mestor/contact-storage/v1\0");
    context.update(SERVICE);
    context.update(id(local).as_bytes());
    let mut associated = Sha256::new();
    associated.update(context.finalize());
    associated.update(id(peer).as_bytes());
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &[local; 32]).unwrap());
    let nonce = [local; 12];
    let mut body = capability.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(associated.finalize()),
        &mut body,
    )
    .unwrap();
    let mut protected = nonce.to_vec();
    protected.extend_from_slice(&body);
    store
        .db
        .execute(
            "UPDATE contacts SET remote_contact_cap = ?1 WHERE peer = ?2",
            params![protected, id(peer).as_bytes()],
        )
        .unwrap();
}

#[tokio::test]
async fn bounded_cycles_recover_lost_replies_and_simultaneous_offline_text() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let cap_a = Capability::new([11; 32]).unwrap();
    let cap_b = Capability::new([22; 32]).unwrap();
    install_peer_capability(&alice, 1, 2, &cap_b);
    install_peer_capability(&bob, 2, 1, &cap_a);
    let contacts_a = Contacts::open(&a.path(root), SERVICE, id(1), &[1; 32]).unwrap();
    let contacts_b = Contacts::open(&b.path(root), SERVICE, id(2), &[2; 32]).unwrap();
    let access_a = alice.mailbox_access().unwrap();
    let access_b = bob.mailbox_access().unwrap();
    let network = Network(Rc::new(RefCell::new(State {
        boxes: vec![
            BoxFixture {
                access: access_a.clone(),
                write: cap_a,
                entries: Vec::new(),
            },
            BoxFixture {
                access: access_b.clone(),
                write: cap_b,
                entries: Vec::new(),
            },
        ],
        ..State::default()
    })));
    let (mut left, mut right) = (
        Synchronizer::new(network.clone(), access_a.clone()),
        Synchronizer::new(network.clone(), access_b.clone()),
    );
    let pub_a = alice.reserve_publication(id(80), NOW).await.unwrap();
    let pub_b = bob.reserve_publication(id(81), NOW).await.unwrap();
    alice
        .initiate(
            &b.identity,
            &crate::claimed_bundle(&pub_b.bundle, &b.identity).unwrap(),
            NOW,
        )
        .await
        .unwrap();
    bob.initiate(
        &a.identity,
        &crate::claimed_bundle(&pub_a.bundle, &a.identity).unwrap(),
        NOW,
    )
    .await
    .unwrap();
    alice
        .queue_text(&b.identity, id(82), "from Alice", NOW)
        .await
        .unwrap();
    bob.queue_text(&a.identity, id(83), "from Bob", NOW)
        .await
        .unwrap();
    network.0.borrow_mut().lost = Some(Fault::Quota);
    assert_eq!(
        left.cycle(&mut alice, &contacts_a, NOW)
            .await
            .unwrap()
            .deferred,
        1
    );
    assert_eq!(
        alice.delivery_status(id(2), id(82)).unwrap(),
        Some(DeliveryStatus::Sending)
    );

    network.0.borrow_mut().lost = Some(Fault::Submit);
    assert_eq!(
        left.cycle(&mut alice, &contacts_a, NOW).await,
        Err(SyncError::Transport(MailboxFailure::Offline))
    );
    assert_eq!(
        alice.delivery_status(id(2), id(82)).unwrap(),
        Some(DeliveryStatus::Sending)
    );
    drop(alice);
    alice = a.reopen(root);
    left = Synchronizer::new(network.clone(), access_a);
    assert_eq!(
        left.cycle(&mut alice, &contacts_a, NOW)
            .await
            .unwrap()
            .uploaded,
        1
    );
    assert_eq!(network.0.borrow().boxes[1].entries.len(), 1);
    assert_eq!(
        alice.delivery_status(id(2), id(82)).unwrap(),
        Some(DeliveryStatus::Queued)
    );

    let later = NOW + 4 * 24 * 60 * 60;
    network.0.borrow_mut().lost = Some(Fault::Fetch);
    assert_eq!(
        right.cycle(&mut bob, &contacts_b, later).await,
        Err(SyncError::Transport(MailboxFailure::Offline))
    );
    assert!(bob.text(id(1), id(82), false).unwrap().is_none());
    assert_eq!(
        right
            .cycle(&mut bob, &contacts_b, later)
            .await
            .unwrap()
            .received,
        1
    );
    assert_eq!(
        bob.text(id(1), id(82), false).unwrap().unwrap().as_str(),
        "from Alice"
    );
    drop(bob);
    bob = b.reopen(root);
    right = Synchronizer::new(network.clone(), access_b);
    network.0.borrow_mut().lost = Some(Fault::Ack);
    assert_eq!(
        right.cycle(&mut bob, &contacts_b, later).await,
        Err(SyncError::Transport(MailboxFailure::Offline))
    );
    assert_eq!(
        alice.delivery_status(id(2), id(82)).unwrap(),
        Some(DeliveryStatus::Queued)
    );
    network.0.borrow_mut().lost = Some(Fault::Submit);
    let pending_receipt = bob.pending_receipts(&a.identity).unwrap();
    assert_eq!(pending_receipt.len(), 1);
    assert_eq!(
        right.cycle(&mut bob, &contacts_b, later).await,
        Err(SyncError::Transport(MailboxFailure::Offline))
    );
    assert!(bob.pending_acks().unwrap().is_empty());
    assert_eq!(bob.pending_receipts(&a.identity).unwrap(), pending_receipt);
    let mailbox_count = network.0.borrow().boxes[0].entries.len();
    assert_eq!(
        right
            .cycle(&mut bob, &contacts_b, later)
            .await
            .unwrap()
            .uploaded,
        1
    );
    assert_eq!(network.0.borrow().boxes[0].entries.len(), mailbox_count);
    assert_eq!(
        left.cycle(&mut alice, &contacts_a, later)
            .await
            .unwrap()
            .received,
        1
    );
    assert_eq!(
        alice.delivery_status(id(2), id(82)).unwrap(),
        Some(DeliveryStatus::Delivered)
    );
    assert_eq!(
        alice.text(id(2), id(83), false).unwrap().unwrap().as_str(),
        "from Bob"
    );
    left.cycle(&mut alice, &contacts_a, later).await.unwrap();
    right.cycle(&mut bob, &contacts_b, later).await.unwrap();
    assert_eq!(
        bob.delivery_status(id(1), id(83)).unwrap(),
        Some(DeliveryStatus::Delivered)
    );
    assert!(alice.pending_receipts(&b.identity).unwrap().is_empty());
    assert!(bob.pending_receipts(&a.identity).unwrap().is_empty());
}

#[tokio::test]
async fn cancelling_the_worker_mid_exchange_preserves_the_committed_send() {
    struct Stall(Option<tokio::sync::oneshot::Sender<()>>);

    impl MailboxTransport for Stall {
        async fn request(
            &mut self,
            request: MailboxRequest,
        ) -> Result<MailboxResponse, MailboxFailure> {
            assert!(matches!(request, MailboxRequest::Submit { .. }));
            self.0.take().unwrap().send(()).unwrap();
            std::future::pending().await
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let (a, b) = (Fixture::new(1), Fixture::new(2));
    let (mut alice, mut bob) = (a.provision(root, &b), b.provision(root, &a));
    let capability = Capability::new([19; 32]).unwrap();
    install_peer_capability(&alice, 1, 2, &capability);
    let contacts = Contacts::open(&a.path(root), SERVICE, id(1), &[1; 32]).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let publication = bob.reserve_publication(id(91), now).await.unwrap();
    let bundle = crate::claimed_bundle(&publication.bundle, &b.identity).unwrap();
    alice.initiate(&b.identity, &bundle, now).await.unwrap();
    alice
        .queue_text(&b.identity, id(92), "cancel me", now)
        .await
        .unwrap();
    let original = alice.pending_sends(&b.identity).unwrap();
    let (entered, wait) = tokio::sync::oneshot::channel();
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let access = alice.mailbox_access().unwrap();
    let mut sync = Synchronizer::new(Stall(Some(entered)), access);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(
            sync.run(&mut alice, &contacts, receiver, |_| panic!(
                "cancelled cycle completed"
            )),
            async {
                wait.await.unwrap();
                stop.send(true).unwrap();
            },
        );
    })
    .await
    .unwrap();
    drop(alice);
    let alice = a.reopen(root);
    assert_eq!(
        alice.delivery_status(id(2), id(92)).unwrap(),
        Some(DeliveryStatus::Sending)
    );
    assert_eq!(alice.pending_sends(&b.identity).unwrap(), original);
}

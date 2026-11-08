use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, InMemIdentityKeyStore, InMemKyberPreKeyStore,
    InMemPreKeyStore, InMemSessionStore, InMemSignedPreKeyStore, KeyPair, KyberPreKeyRecord,
    KyberPreKeyStore, PreKeyBundle, SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem,
};
use mestor_contacts::{
    Action, Error, Fingerprint, Identity, Invitation, InviteLink, SignalStores, State, Store,
};
use mestor_protocol::{
    account::{FlowId, Username},
    contact::{invitation_link_proof, messaging_key_proof},
    directory::{DirectoryEntry, DisplayName},
    mailbox::{Capability, Envelope, MailboxResponse, ManageAction, Scope},
};
use rand09::{TryRngCore, rngs::OsRng};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::path::Path;

const SERVICE: [u8; 64] = [42; 64];
const NOW: u64 = 1_700_000_000;
const EXPIRES: u64 = NOW + 500;

fn id(n: u8) -> FlowId {
    FlowId::new([n; 16]).unwrap()
}
fn cap(n: u8) -> Capability {
    Capability::new([n; 32]).unwrap()
}

fn certify(account: u8, seed: u8, generation: u64, keys: &IdentityKeyPair) -> Identity {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
    let messaging = keys.identity_key().serialize();
    let key = messaging.as_ref().try_into().unwrap();
    let proof = signer.sign(&messaging_key_proof(
        &SERVICE,
        id(account),
        generation,
        &key,
    ));
    Identity::verify(
        &SERVICE,
        id(account),
        signer.public_key().as_ref().try_into().unwrap(),
        generation,
        key,
        proof.as_ref().try_into().unwrap(),
    )
    .unwrap()
}

struct Peer {
    cert: Identity,
    identity: InMemIdentityKeyStore,
    sessions: InMemSessionStore,
    prekeys: InMemPreKeyStore,
    signed: InMemSignedPreKeyStore,
    kyber: InMemKyberPreKeyStore,
}

impl Peer {
    fn new(n: u8) -> Self {
        let keys = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
        Self {
            cert: certify(n, n, 1, &keys),
            identity: InMemIdentityKeyStore::new(keys, u32::from(n)),
            sessions: InMemSessionStore::new(),
            prekeys: InMemPreKeyStore::new(),
            signed: InMemSignedPreKeyStore::new(),
            kyber: InMemKyberPreKeyStore::new(),
        }
    }

    fn stores(&mut self) -> SignalStores<'_> {
        SignalStores {
            sessions: &mut self.sessions,
            identity: &self.identity,
            prekeys: &mut self.prekeys,
            signed_prekeys: &self.signed,
            kyber_prekeys: &mut self.kyber,
        }
    }

    async fn bundle(&mut self, registration: u32, keys: &IdentityKeyPair) -> PreKeyBundle {
        let mut rng = OsRng.unwrap_err();
        let signed = KeyPair::generate(&mut rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signed_proof = keys
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .unwrap();
        let kyber_proof = keys
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut rng)
            .unwrap();
        let timestamp = Timestamp::from_epoch_millis(NOW * 1_000);
        self.signed
            .save_signed_pre_key(
                2.into(),
                &SignedPreKeyRecord::new(2.into(), timestamp, &signed, &signed_proof),
            )
            .await
            .unwrap();
        self.kyber
            .save_kyber_pre_key(
                3.into(),
                &KyberPreKeyRecord::new(3.into(), timestamp, &kyber, &kyber_proof),
            )
            .await
            .unwrap();
        PreKeyBundle::new(
            registration,
            self.cert.address().device_id(),
            None,
            2.into(),
            signed.public_key,
            signed_proof.to_vec(),
            3.into(),
            kyber.public_key,
            kyber_proof.to_vec(),
            *keys.identity_key(),
        )
        .unwrap()
    }
}

fn store(path: &Path, who: u8) -> Store {
    Store::open(path, SERVICE, id(who), &[who; 32]).unwrap()
}

fn invitation(request: u8, sender: u8, recipient: u8, action: Action) -> Invitation {
    Invitation {
        request: id(request),
        sender: id(sender),
        recipient: id(recipient),
        expires_at: EXPIRES,
        action,
    }
}

async fn connect(a: &mut Peer, b: &mut Peer, alice: &Store) {
    use libsignal_protocol::IdentityKeyStore;
    let keys = b.identity.get_identity_key_pair().await.unwrap();
    let bundle = b.bundle(2, &keys).await;
    let local = a.cert.clone();
    alice
        .initiate_invitation(&local, &b.cert, &bundle, NOW, &mut a.stores())
        .await
        .unwrap();
}

async fn seal(
    sender: &mut Peer,
    recipient: &Peer,
    source: &Store,
    invite: &Invitation,
) -> Envelope {
    let local = sender.cert.clone();
    source
        .seal_invitation(&local, &recipient.cert, invite, NOW, &mut sender.stores())
        .await
        .unwrap()
}

async fn deliver(
    sender: &Peer,
    recipient: &mut Peer,
    target: &mut Store,
    envelope: &Envelope,
) -> Result<State, Error> {
    let local = recipient.cert.clone();
    let opened = target
        .open_invitation(&local, &sender.cert, envelope, NOW, &mut recipient.stores())
        .await?;
    target.receive(&opened, NOW)
}

#[tokio::test]
async fn offline_encrypted_requests_reciprocal_acceptance_and_removal() {
    let temp = tempfile::tempdir().unwrap();
    let (a_path, b_path) = (temp.path().join("alice"), temp.path().join("bob"));
    let (mut alice, mut bob) = (store(&a_path, 1), store(&b_path, 2));
    let (mut a, mut b) = (Peer::new(1), Peer::new(2));
    connect(&mut a, &mut b, &alice).await;
    let request = invitation(4, 1, 2, Action::Request(cap(7)));
    assert_eq!(
        alice.record_outgoing(&b.cert, &request, NOW, None),
        Ok(State::OutgoingPending)
    );
    let envelope = seal(&mut a, &b, &alice, &request).await;
    assert_eq!(envelope.as_bytes()[0], 2);
    assert!(
        !envelope
            .as_bytes()
            .windows(32)
            .any(|bytes| bytes == cap(7).as_bytes())
    );

    drop(bob);
    bob = store(&b_path, 2);
    let local = b.cert.clone();
    let mut tampered = envelope.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        bob.open_invitation(
            &local,
            &a.cert,
            &Envelope::new(tampered).unwrap(),
            NOW,
            &mut b.stores()
        )
        .await
        .is_err()
    );
    let opened = bob
        .open_invitation(&local, &a.cert, &envelope, NOW, &mut b.stores())
        .await
        .unwrap();
    assert_eq!(opened.invitation(), &request);
    assert_eq!(bob.receive(&opened, NOW), Ok(State::IncomingPending));
    drop(bob);
    bob = store(&b_path, 2);
    assert_eq!(bob.receive(&opened, NOW), Ok(State::IncomingPending));
    assert_eq!(bob.receive(&opened, EXPIRES), Err(Error::Expired));
    assert_eq!(
        bob.reply_capability(id(1), id(4), NOW).unwrap(),
        Some(cap(7))
    );
    assert_eq!(bob.peer_identity(id(1)).unwrap(), Some(a.cert.clone()));
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &envelope).await,
        Err(Error::Encryption)
    );

    let conflicting = invitation(4, 1, 2, Action::Request(cap(8)));
    let wire = seal(&mut a, &b, &alice, &conflicting).await;
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &wire).await,
        Err(Error::Conflict)
    );
    let reciprocal = invitation(5, 2, 1, Action::Request(cap(8)));
    assert_eq!(
        bob.record_outgoing(&a.cert, &reciprocal, NOW, None),
        Ok(State::ReciprocalPending)
    );
    let wire = seal(&mut b, &a, &bob, &reciprocal).await;
    assert_eq!(
        deliver(&b, &mut a, &mut alice, &wire).await,
        Ok(State::ReciprocalPending)
    );

    let accept = invitation(4, 2, 1, Action::Accept(cap(9)));
    let conversation = bob.contact(id(1)).unwrap().unwrap().conversation;
    assert_eq!(
        bob.grant_action(&a.cert, &accept, NOW),
        Ok(ManageAction::Install {
            scope: Scope::Contact(conversation),
            digest: cap(9).digest(),
        })
    );
    assert_eq!(
        bob.record_outgoing(&a.cert, &accept, NOW, None),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        bob.record_outgoing(&a.cert, &accept, NOW, Some(&MailboxResponse::Managed)),
        Ok(State::Accepted)
    );
    let wire = seal(&mut b, &a, &bob, &accept).await;
    assert_eq!(
        deliver(&b, &mut a, &mut alice, &wire).await,
        Ok(State::Accepted)
    );
    assert_eq!(
        alice.contact(id(2)).unwrap().unwrap().conversation,
        conversation
    );
    let confirm = invitation(4, 1, 2, Action::Confirm(cap(10)));
    assert_eq!(
        alice.grant_action(&b.cert, &confirm, NOW),
        Ok(ManageAction::Install {
            scope: Scope::Contact(conversation),
            digest: cap(10).digest(),
        })
    );
    alice
        .record_outgoing(&b.cert, &confirm, NOW, Some(&MailboxResponse::Managed))
        .unwrap();
    let wire = seal(&mut a, &b, &alice, &confirm).await;
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &wire).await,
        Ok(State::Accepted)
    );
    assert_eq!(alice.submission_capability(id(2)).unwrap(), Some(cap(9)));
    assert_eq!(bob.submission_capability(id(1)).unwrap(), Some(cap(10)));
    let database = std::fs::read(&b_path).unwrap();
    assert!(
        !database
            .windows(32)
            .any(|bytes| bytes == cap(10).as_bytes())
    );

    let remove = invitation(12, 1, 2, Action::Remove);
    let wire = seal(&mut a, &b, &alice, &remove).await;
    assert_eq!(
        alice.record_outgoing(&b.cert, &remove, NOW, None),
        Ok(State::Removed)
    );
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &wire).await,
        Ok(State::Removed)
    );
    drop(bob);
    let bob = store(&b_path, 2);
    assert_eq!(bob.submission_capability(id(1)).unwrap(), None);
    assert_eq!(
        bob.pending_fences().unwrap(),
        vec![(
            id(1),
            ManageAction::Block {
                contact: conversation
            }
        )]
    );
    bob.confirm_fence(id(1), &MailboxResponse::Managed).unwrap();
    assert!(bob.pending_fences().unwrap().is_empty());
}

#[tokio::test]
async fn rejection_grants_nothing_and_block_fences_delayed_and_new_requests() {
    let temp = tempfile::tempdir().unwrap();
    let (mut a, mut b) = (Peer::new(1), Peer::new(2));
    let (mut alice, mut bob) = (
        store(&temp.path().join("a"), 1),
        store(&temp.path().join("b"), 2),
    );
    connect(&mut a, &mut b, &alice).await;
    let request = invitation(4, 1, 2, Action::Request(cap(7)));
    alice.record_outgoing(&b.cert, &request, NOW, None).unwrap();
    let wire = seal(&mut a, &b, &alice, &request).await;
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &wire).await,
        Ok(State::IncomingPending)
    );
    let reject = invitation(4, 2, 1, Action::Reject);
    assert_eq!(
        bob.grant_action(&a.cert, &reject, NOW),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        bob.record_outgoing(&a.cert, &reject, NOW, None),
        Ok(State::Rejected)
    );
    let wire = seal(&mut b, &a, &bob, &reject).await;
    assert_eq!(
        deliver(&b, &mut a, &mut alice, &wire).await,
        Ok(State::Rejected)
    );
    assert_eq!(alice.submission_capability(id(2)).unwrap(), None);
    assert_eq!(bob.submission_capability(id(1)).unwrap(), None);
    assert_eq!(
        bob.grant_action(&a.cert, &invitation(4, 2, 1, Action::Accept(cap(8))), NOW),
        Err(Error::InvalidTransition)
    );
    let newer = invitation(5, 1, 2, Action::Request(cap(7)));
    let queued = seal(&mut a, &b, &alice, &newer).await;
    let fence = bob.block(&a.cert).unwrap();
    drop(bob);
    bob = store(&temp.path().join("b"), 2);
    assert_eq!(bob.pending_fences().unwrap(), vec![(id(1), fence)]);
    assert_eq!(
        deliver(&a, &mut b, &mut bob, &queued).await,
        Err(Error::InvalidTransition)
    );
    assert_eq!(bob.contact(id(1)).unwrap().unwrap().state, State::Blocked);
}

#[tokio::test]
async fn signed_links_fingerprint_and_directory_rename_preserve_the_pin() {
    let temp = tempfile::tempdir().unwrap();
    let (mut a, b) = (Peer::new(1), Peer::new(2));
    let mut alice = store(&temp.path().join("a"), 1);
    let signer = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    let proof = signer.sign(&invitation_link_proof(
        &SERVICE,
        id(2),
        1,
        b.cert
            .messaging_key()
            .serialize()
            .as_ref()
            .try_into()
            .unwrap(),
        id(20),
        &cap(21),
        EXPIRES,
    ));
    let link = InviteLink::new(
        &SERVICE,
        b.cert.clone(),
        id(20),
        cap(21),
        EXPIRES,
        proof.as_ref().try_into().unwrap(),
        NOW,
    )
    .unwrap();
    let encoded = link.encode();
    let parsed = InviteLink::parse(&SERVICE, &encoded, NOW).unwrap();
    assert_eq!(parsed.identity(), &b.cert);
    assert_eq!(parsed.route(), id(20));
    assert_eq!(parsed.capability(), &cap(21));
    assert_eq!(parsed.expires_at(), EXPIRES);
    assert_eq!(
        InviteLink::parse(&SERVICE, &encoded, EXPIRES).unwrap_err(),
        Error::Expired
    );
    assert!(InviteLink::parse(&[43; 64], &encoded, NOW).is_err());
    let mut tampered = encoded.into_bytes();
    tampered[70] = if tampered[70] == b'A' { b'B' } else { b'A' };
    assert!(InviteLink::parse(&SERVICE, std::str::from_utf8(&tampered).unwrap(), NOW).is_err());

    let mut entry = DirectoryEntry {
        account: id(2),
        username: Username::new("bob").unwrap(),
        display_name: DisplayName::new("Bob").unwrap(),
        ownership_key: *b.cert.owner_key(),
    };
    parsed.identity().check_directory(&entry).unwrap();
    let request = invitation(4, 1, 2, Action::Request(cap(7)));
    alice
        .record_outgoing(parsed.identity(), &request, NOW, None)
        .unwrap();
    alice.refresh_directory(&b.cert, &entry).unwrap();
    let original = alice.contact(id(2)).unwrap().unwrap();

    let alice_print = Fingerprint::new(&SERVICE, &a.cert, &b.cert).unwrap();
    let bob_print = Fingerprint::new(&SERVICE, &b.cert, &a.cert).unwrap();
    assert_eq!(alice_print.display().unwrap(), bob_print.display().unwrap());
    assert_eq!(alice_print.display().unwrap().len(), 60);
    assert!(
        !alice
            .verify_fingerprint(&a.cert, &b.cert, &"0".repeat(60))
            .unwrap()
    );
    assert!(
        alice
            .verify_fingerprint(&a.cert, &b.cert, &bob_print.display().unwrap())
            .unwrap()
    );
    assert!(
        alice
            .verify_scan(&a.cert, &b.cert, &bob_print.qr_payload().unwrap())
            .unwrap()
    );
    entry.username = Username::new("bob_renamed").unwrap();
    alice.refresh_directory(&b.cert, &entry).unwrap();
    let renamed = alice.contact(id(2)).unwrap().unwrap();
    assert_eq!(renamed.conversation, original.conversation);
    assert_eq!(renamed.username, Some(entry.username.clone()));
    assert!(renamed.verified);

    let keys = IdentityKeyPair::generate(&mut OsRng.unwrap_err());
    let malicious = certify(2, 9, 1, &keys);
    entry.ownership_key = *malicious.owner_key();
    assert_eq!(malicious.check_directory(&entry), Ok(()));
    assert_eq!(
        alice.refresh_directory(&malicious, &entry),
        Err(Error::IdentityChanged)
    );
    assert_eq!(
        alice.refresh_directory(&b.cert, &entry),
        Err(Error::IdentityChanged)
    );
    let replacement = certify(2, 2, 2, &keys);
    let local = a.cert.clone();
    assert!(matches!(
        alice
            .seal_invitation(&local, &replacement, &request, NOW, &mut a.stores())
            .await,
        Err(Error::IdentityChanged)
    ));
    assert!(
        !Fingerprint::new(&SERVICE, &replacement, &a.cert)
            .unwrap()
            .matches_scan(&alice_print.qr_payload().unwrap())
            .unwrap()
    );
    assert_eq!(alice.contact(id(2)).unwrap().unwrap(), renamed);
}

use super::*;
use mestor_protocol::{
    directory::DirectoryAction,
    mailbox::{
        Capability, Envelope, MAX_ENVELOPE_BYTES, MailboxRequest, MailboxResponse, ManageAction,
        RETRY_SECONDS, Receipt, Scope,
    },
};
use mestor_server::mailbox::Limits;

const DENIED: ResponseMessage = ResponseMessage::Error(ErrorCode::MailboxUnavailable);
const FULL: ResponseMessage = ResponseMessage::Error(ErrorCode::MailboxQuota);
const MANAGED: ResponseMessage = ResponseMessage::Mailbox(MailboxResponse::Managed);
const ACKED: ResponseMessage = ResponseMessage::Mailbox(MailboxResponse::Acked);

fn id(value: u8) -> FlowId {
    FlowId::new([value; 16]).unwrap()
}

fn capability(value: u8) -> Capability {
    Capability::new([value; 32]).unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn submit(capability: &Capability, n: u8, created_at: u64, bytes: Vec<u8>) -> MailboxRequest {
    MailboxRequest::Submit {
        capability: capability.clone(),
        submission: id(n),
        created_at,
        envelope: Envelope::new(bytes).unwrap(),
    }
}

fn fetch(capability: &Capability, after: u64) -> MailboxRequest {
    MailboxRequest::Fetch {
        capability: capability.clone(),
        after,
    }
}

fn fetch_invitations(capability: &Capability, after: u64) -> MailboxRequest {
    MailboxRequest::FetchInvitations {
        capability: capability.clone(),
        after,
    }
}
fn ack(capability: &Capability, receipt: &Receipt) -> MailboxRequest {
    MailboxRequest::Ack {
        capability: capability.clone(),
        sequence: receipt.sequence,
        digest: receipt.digest,
    }
}

async fn call(channel: &mut Channel, operation: MailboxRequest) -> ResponseMessage {
    send(channel, &request(2, RequestMessage::Mailbox(operation))).await;
    let reply = response(channel).await;
    assert_eq!(reply.request_id, 2);
    reply.message
}

async fn run(server: &Running, operation: MailboxRequest) -> ResponseMessage {
    let mut channel = server.connect().await;
    let reply = call(&mut channel, operation).await;
    channel.close().await.unwrap();
    reply
}

async fn manage(
    server: &Running,
    session: &ClientSession,
    seed: &[u8; 32],
    action: ManageAction,
) -> ResponseMessage {
    let mut channel = server.connect().await;
    let operation = session
        .mailbox_request(channel.take_context().unwrap(), action, seed)
        .unwrap();
    let reply = call(&mut channel, operation).await;
    channel.close().await.unwrap();
    reply
}

async fn install(
    server: &Running,
    session: &ClientSession,
    seed: &[u8; 32],
    scope: Scope,
    capability: &Capability,
) {
    assert_eq!(
        manage(
            server,
            session,
            seed,
            ManageAction::Install {
                scope,
                digest: capability.digest()
            }
        )
        .await,
        MANAGED
    );
}

fn receipt(reply: ResponseMessage) -> Receipt {
    let ResponseMessage::Mailbox(MailboxResponse::Submitted(receipt)) = reply else {
        panic!("expected submission receipt, received {reply:?}")
    };
    receipt
}

fn page(reply: ResponseMessage) -> mestor_protocol::mailbox::Page {
    let ResponseMessage::Mailbox(MailboxResponse::Page(page)) = reply else {
        panic!("expected mailbox page, received {reply:?}")
    };
    page
}

pub(super) async fn load_round_trip(
    server: &Running,
    session: &ClientSession,
    seed: &[u8; 32],
    user: u8,
) {
    let [writer, reader, acker] = [0, 1, 2].map(|kind| {
        let mut bytes = [user; 32];
        bytes[0] = kind;
        Capability::new(bytes).unwrap()
    });
    install(server, session, seed, Scope::Contact(id(user)), &writer).await;
    install(server, session, seed, Scope::Fetch, &reader).await;
    install(server, session, seed, Scope::Ack, &acker).await;
    let envelope = vec![user; 4096];
    let accepted = receipt(run(server, submit(&writer, user, now(), envelope.clone())).await);
    let inbox = page(run(server, fetch(&reader, 0)).await);
    assert_eq!(inbox.items().len(), 1);
    assert_eq!(inbox.items()[0].receipt, accepted);
    assert_eq!(inbox.items()[0].envelope.as_bytes(), envelope);
    assert_eq!(run(server, ack(&acker, &accepted)).await, ACKED);
}

#[tokio::test]
async fn scopes_are_disjoint_and_ack_is_scoped_to_owner_sequence_and_digest() {
    let server = Running::start().await;
    let a = enroll(&server).await;
    let b = enroll_as(&server, 9, "bob").await;
    let (_, a_seed) = a.private_seeds();
    let (_, b_seed) = b.private_seeds();
    let alice = login(&server, a_seed, SessionScope::Device).await;
    let bob = login_as(&server, "bob", b_seed, SessionScope::Device).await;
    let invitation = capability(1);
    let contact = capability(2);
    let reader = capability(3);
    let acker = capability(4);
    let b_acker = capability(5);
    let unknown = capability(6);
    install(
        &server,
        &alice,
        a_seed,
        Scope::Invitation(id(1)),
        &invitation,
    )
    .await;
    install(&server, &alice, a_seed, Scope::Contact(id(1)), &contact).await;
    install(&server, &alice, a_seed, Scope::Fetch, &reader).await;
    install(&server, &alice, a_seed, Scope::Ack, &acker).await;
    install(&server, &bob, b_seed, Scope::Ack, &b_acker).await;

    let time = now();
    let invite = receipt(run(&server, submit(&invitation, 8, time, vec![1])).await);
    let message = receipt(run(&server, submit(&contact, 8, time, vec![2])).await);
    assert_ne!(invite.sequence, message.sequence);
    for denied in [
        submit(&unknown, 8, time, vec![1]),
        submit(&reader, 8, time, vec![1]),
        submit(&acker, 8, time, vec![1]),
        fetch(&contact, 0),
        fetch(&invitation, 0),
        fetch_invitations(&invitation, 0),
        fetch(&acker, 0),
        ack(&reader, &message),
        ack(&b_acker, &message),
        ack(&invitation, &invite),
    ] {
        assert_eq!(run(&server, denied).await, DENIED);
    }
    let mut wrong = message.clone();
    wrong.digest = invite.digest;
    assert_eq!(run(&server, ack(&acker, &wrong)).await, DENIED);
    assert_eq!(
        page(run(&server, fetch(&reader, 0)).await).items()[0].receipt,
        message
    );
    assert_eq!(run(&server, ack(&acker, &message)).await, ACKED);
    assert_eq!(run(&server, ack(&acker, &message)).await, ACKED);
    assert_eq!(
        page(run(&server, fetch_invitations(&reader, 0)).await).items()[0].receipt,
        invite
    );

    let scope = ManageAction::Install {
        scope: Scope::Ack,
        digest: unknown.digest(),
    };
    assert_eq!(
        manage(
            &server,
            &alice,
            a_seed,
            ManageAction::Install {
                scope: Scope::Contact(id(1)),
                digest: invitation.digest(),
            }
        )
        .await,
        DENIED,
    );
    let mut one = server.connect().await;
    let signed = alice
        .mailbox_request(one.take_context().unwrap(), scope, a_seed)
        .unwrap();
    assert_eq!(run(&server, signed).await, DENIED);

    assert_eq!(
        manage(
            &server,
            &alice,
            a_seed,
            ManageAction::Revoke {
                digest: contact.digest()
            }
        )
        .await,
        MANAGED
    );
    assert_eq!(
        run(&server, submit(&contact, 9, time, vec![1])).await,
        DENIED
    );
    assert_eq!(
        manage(
            &server,
            &alice,
            a_seed,
            ManageAction::Install {
                scope: Scope::Contact(id(1)),
                digest: contact.digest()
            }
        )
        .await,
        DENIED
    );
    server.finish().await;
}

#[tokio::test]
async fn dropped_upload_and_ack_replies_survive_server_restarts() {
    let (_, setup) = QualificationSetup::generate_record().unwrap();
    let server = Running::start_with(
        QualificationSetup::read_record(setup.as_slice()).unwrap(),
        tempfile::tempdir().unwrap(),
        Config::default(),
    )
    .await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let writer = capability(11);
    let reader = capability(12);
    let acker = capability(13);
    install(&server, &owner, seed, Scope::Contact(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;
    install(&server, &owner, seed, Scope::Ack, &acker).await;
    let time = now();
    let invite_writer = capability(14);
    install(
        &server,
        &owner,
        seed,
        Scope::Invitation(id(2)),
        &invite_writer,
    )
    .await;
    let invite_upload = submit(&invite_writer, 1, time, vec![3; 128]);
    let queued_invite = receipt(run(&server, invite_upload.clone()).await);
    let upload = submit(&writer, 1, time, vec![7; 4096]);
    let mut channel = server.connect().await;
    send(
        &mut channel,
        &request(2, RequestMessage::Mailbox(upload.clone())),
    )
    .await;
    channel.close().await.unwrap();
    let original = timeout(Duration::from_secs(2), async {
        loop {
            let page = page(run(&server, fetch(&reader, 0)).await);
            if let Some(item) = page.items().first() {
                break item.receipt.clone();
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let directory = server.stop().await;
    let server = Running::start_with(
        QualificationSetup::read_record(setup.as_slice()).unwrap(),
        directory,
        Config::default(),
    )
    .await;
    assert_eq!(receipt(run(&server, upload.clone()).await), original);
    assert_eq!(receipt(run(&server, invite_upload).await), queued_invite);
    let offline = page(run(&server, fetch_invitations(&reader, 0)).await);
    assert_eq!(offline.items()[0].receipt, queued_invite);
    assert_eq!(offline.items()[0].envelope.as_bytes(), &[3; 128]);
    assert_eq!(run(&server, ack(&acker, &queued_invite)).await, ACKED);
    assert_eq!(
        run(&server, submit(&writer, 1, time, vec![8])).await,
        ResponseMessage::Error(ErrorCode::SubmissionConflict)
    );
    let mut channel = server.connect().await;
    send(
        &mut channel,
        &request(2, RequestMessage::Mailbox(ack(&acker, &original))),
    )
    .await;
    channel.close().await.unwrap();
    timeout(Duration::from_secs(2), async {
        while !page(run(&server, fetch(&reader, 0)).await)
            .items()
            .is_empty()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let directory = server.stop().await;
    let server = Running::start_with(
        QualificationSetup::read_record(setup.as_slice()).unwrap(),
        directory,
        Config::default(),
    )
    .await;
    assert_eq!(run(&server, ack(&acker, &original)).await, ACKED);
    assert_eq!(receipt(run(&server, upload).await), original);
    assert!(
        page(run(&server, fetch(&reader, 0)).await)
            .items()
            .is_empty()
    );
    server.finish().await;
}

#[tokio::test]
async fn quotas_apply_atomically_and_ack_releases_both_byte_budgets() {
    let config = Config {
        mailbox_limits: Limits {
            envelope_bytes: 6,
            queue_items: 2,
            mailbox_bytes: 9,
            global_bytes: 12,
            fetch_items: 1,
            ..Limits::default()
        },
        ..Config::default()
    };
    let server = Running::start_with(
        QualificationSetup::generate().unwrap(),
        tempfile::tempdir().unwrap(),
        config,
    )
    .await;
    let a = enroll(&server).await;
    let b = enroll_as(&server, 9, "bob").await;
    let (_, a_seed) = a.private_seeds();
    let (_, b_seed) = b.private_seeds();
    let alice = login(&server, a_seed, SessionScope::Device).await;
    let bob = login_as(&server, "bob", b_seed, SessionScope::Device).await;
    let a_send = capability(21);
    let b_send = capability(22);
    let a_read = capability(23);
    let a_ack = capability(24);
    install(&server, &alice, a_seed, Scope::Contact(id(1)), &a_send).await;
    install(&server, &bob, b_seed, Scope::Contact(id(2)), &b_send).await;
    install(&server, &alice, a_seed, Scope::Fetch, &a_read).await;
    install(&server, &alice, a_seed, Scope::Ack, &a_ack).await;

    let t = now();
    assert_eq!(run(&server, submit(&a_send, 1, t, vec![7; 7])).await, FULL);
    let first = submit(&a_send, 1, t, vec![1; 6]);
    let first_receipt = receipt(run(&server, first.clone()).await);
    assert_eq!(run(&server, submit(&a_send, 2, t, vec![2; 4])).await, FULL);
    receipt(run(&server, submit(&a_send, 2, t, vec![2; 3])).await);
    assert_eq!(run(&server, submit(&a_send, 3, t, vec![3])).await, FULL);
    let page_one = page(run(&server, fetch(&a_read, 0)).await);
    assert_eq!(page_one.items()[0].receipt, first_receipt);
    assert!(page_one.more());
    let page_two = page(run(&server, fetch(&a_read, first_receipt.sequence)).await);
    assert_eq!(page_two.items().len(), 1);
    assert!(!page_two.more());
    receipt(run(&server, submit(&b_send, 1, t, vec![4; 3])).await);
    assert_eq!(run(&server, submit(&b_send, 2, t, vec![5])).await, FULL);
    assert_eq!(receipt(run(&server, first).await), first_receipt);
    assert_eq!(run(&server, ack(&a_ack, &first_receipt)).await, ACKED);
    let (a_result, b_result) = tokio::join!(
        run(&server, submit(&a_send, 3, t, vec![6; 6])),
        run(&server, submit(&b_send, 2, t, vec![5; 6])),
    );
    assert_eq!(
        [&a_result, &b_result]
            .into_iter()
            .filter(|r| **r == FULL)
            .count(),
        1
    );
    assert!(
        matches!(
            a_result,
            ResponseMessage::Mailbox(MailboxResponse::Submitted(_))
        ) || matches!(
            b_result,
            ResponseMessage::Mailbox(MailboxResponse::Submitted(_))
        )
    );
    server.finish().await;
}

#[tokio::test]
async fn extended_tls_page_stops_at_ciphertext_budget_and_paginates() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let writer = capability(31);
    let reader = capability(32);
    install(&server, &owner, seed, Scope::Contact(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;
    let t = now();
    let mut receipts = Vec::new();
    for n in 1..=9 {
        receipts.push(receipt(
            run(&server, submit(&writer, n, t, vec![n; MAX_ENVELOPE_BYTES])).await,
        ));
    }
    let first = page(run(&server, fetch(&reader, 0)).await);
    assert_eq!(first.items().len(), 8);
    assert!(first.more());
    assert_eq!(first.items()[7].receipt, receipts[7]);
    assert_eq!(
        first.items()[7].envelope.as_bytes(),
        vec![8; MAX_ENVELOPE_BYTES]
    );
    let second = page(run(&server, fetch(&reader, receipts[7].sequence)).await);
    assert_eq!(second.items().len(), 1);
    assert_eq!(second.items()[0].receipt, receipts[8]);
    assert!(!second.more());
    server.finish().await;
}

#[tokio::test]
async fn block_and_replacement_fence_already_open_streams_and_racing_submits() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let blocked = capability(41);
    let previous = capability(42);
    let reader = capability(43);
    install(&server, &owner, seed, Scope::Contact(id(1)), &blocked).await;
    install(&server, &owner, seed, Scope::Contact(id(2)), &previous).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;
    let t = now();
    let mut open_before_block = server.connect().await;
    let (attempt, block) = tokio::join!(
        run(&server, submit(&blocked, 1, t, vec![1])),
        manage(
            &server,
            &owner,
            seed,
            ManageAction::Block { contact: id(1) }
        ),
    );
    assert_eq!(block, MANAGED);
    let first_accepted = match attempt {
        DENIED => 0,
        ResponseMessage::Mailbox(MailboxResponse::Submitted(_)) => 1,
        other => panic!("unexpected race result: {other:?}"),
    };
    assert_eq!(
        call(&mut open_before_block, submit(&blocked, 2, t, vec![2])).await,
        DENIED
    );
    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::Install {
                scope: Scope::Invitation(id(1)),
                digest: capability(44).digest()
            }
        )
        .await,
        DENIED
    );
    assert_eq!(
        page(run(&server, fetch(&reader, 0)).await).items().len(),
        first_accepted
    );

    let next = &[75; 32];
    let stable = receipt(run(&server, submit(&previous, 5, t, vec![5])).await);
    let (recovery, change) = account_changes::recovery_authorization(&server, next, 90).await;
    let mut open_before_replacement = server.connect().await;
    let (attempt, replaced) = tokio::join!(
        run(&server, submit(&previous, 3, t, vec![3])),
        account_changes::replacement(&server, &recovery, next, change),
    );
    assert_eq!(
        replaced,
        ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2))
    );
    let second_accepted = match attempt {
        DENIED => 0,
        ResponseMessage::Mailbox(MailboxResponse::Submitted(_)) => 1,
        other => panic!("unexpected race result: {other:?}"),
    };
    assert_eq!(
        call(
            &mut open_before_replacement,
            submit(&previous, 4, t, vec![4])
        )
        .await,
        DENIED
    );
    assert_eq!(run(&server, fetch(&reader, 0)).await, DENIED);
    let active = login(&server, next, SessionScope::Device).await;
    let fresh = capability(45);
    install(&server, &active, next, Scope::Fetch, &fresh).await;
    let fresh_sender = capability(46);
    install(&server, &active, next, Scope::Contact(id(2)), &fresh_sender).await;
    assert_eq!(
        receipt(run(&server, submit(&fresh_sender, 5, t, vec![5])).await),
        stable
    );
    assert_eq!(
        manage(
            &server,
            &active,
            next,
            ManageAction::Install {
                scope: Scope::Contact(id(1)),
                digest: capability(47).digest(),
            }
        )
        .await,
        DENIED,
    );
    assert_eq!(
        page(run(&server, fetch(&fresh, 0)).await).items().len(),
        first_accepted + second_accepted + 1
    );
    server.finish().await;
}

#[tokio::test]
async fn expiry_hides_payloads_keeps_receipts_and_reclaims_them_in_bounded_batches() {
    let config = Config {
        mailbox_limits: Limits {
            cleanup_items: 1,
            ..Limits::default()
        },
        ..Config::default()
    };
    let server = Running::start_with(
        QualificationSetup::generate().unwrap(),
        tempfile::tempdir().unwrap(),
        config,
    )
    .await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let writer = capability(51);
    let reader = capability(52);
    install(&server, &owner, seed, Scope::Contact(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;
    let t = now();
    assert_eq!(
        run(&server, submit(&writer, 1, t - RETRY_SECONDS, vec![1])).await,
        ResponseMessage::Error(ErrorCode::SubmissionExpired)
    );
    assert_eq!(
        run(&server, submit(&writer, 1, t + 360, vec![1])).await,
        ResponseMessage::Error(ErrorCode::SubmissionExpired)
    );
    let a = submit(&writer, 1, t, vec![1]);
    let b = submit(&writer, 2, t, vec![2]);
    let first = receipt(run(&server, a.clone()).await);
    receipt(run(&server, b).await);
    server
        .sql(format!(
            "CREATE TRIGGER block_expiry BEFORE UPDATE OF ciphertext ON mailbox_entries
            WHEN NEW.ciphertext IS NULL BEGIN SELECT RAISE(ABORT, 'fixture'); END;
         UPDATE mailbox_entries SET accepted_at = {}, expires_at = {}",
            t - 10,
            t - 1,
        ))
        .await;
    assert!(
        page(run(&server, fetch(&reader, 0)).await)
            .items()
            .is_empty()
    );
    assert_eq!(
        receipt(run(&server, a.clone()).await).sequence,
        first.sequence
    );
    assert_eq!(totals(&server).await, (2, 2));
    server.sql("DROP TRIGGER block_expiry".into()).await;
    timeout(Duration::from_secs(4), async {
        while totals(&server).await != (0, 2) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    server
        .sql(format!("UPDATE mailbox_entries SET purge_at = {}", t - 1))
        .await;
    timeout(Duration::from_secs(4), async {
        while totals(&server).await != (0, 0) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    server.finish().await;
}

async fn totals(server: &Running) -> (i64, i64) {
    server
        .database
        .transaction(|tx| {
            tx.query_row(
                "SELECT queued_bytes, receipts FROM mailbox_totals WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(Into::into)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn disk_full_preserves_mailbox_and_allows_the_same_submission_to_retry() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let writer = capability(71);
    let reader = capability(72);
    install(&server, &owner, seed, Scope::Contact(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;

    let t = now();
    let first = receipt(run(&server, submit(&writer, 1, t, vec![1])).await);
    let before = page(run(&server, fetch(&reader, 0)).await);
    let before_totals = totals(&server).await;
    let previous_limit = server
        .database
        .transaction(|tx| {
            tx.execute_batch("CREATE TABLE disk_full_probe (payload BLOB)")?;
            let previous =
                tx.pragma_query_value(None, "max_page_count", |row| row.get::<_, i64>(0))?;
            let pages = tx.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))?;
            let limit = tx.pragma_update_and_check(None, "max_page_count", pages, |row| {
                row.get::<_, i64>(0)
            })?;
            assert_eq!(limit, pages);
            Ok(previous)
        })
        .await
        .unwrap();
    let probe = server
        .database
        .transaction(|tx| {
            let error = tx
                .execute(
                    "INSERT INTO disk_full_probe VALUES (zeroblob(?1))",
                    [MAX_ENVELOPE_BYTES as i64],
                )
                .unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DiskFull)
            );
            Err::<(), _>(error.into())
        })
        .await;
    assert_eq!(probe, Err(mestor_server::db::DbError::Storage));

    let pending = submit(&writer, 2, t, vec![2; MAX_ENVELOPE_BYTES]);
    assert_eq!(
        run(&server, pending.clone()).await,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert_eq!(page(run(&server, fetch(&reader, 0)).await), before);
    assert_eq!(totals(&server).await, before_totals);

    server
        .database
        .transaction(move |tx| {
            tx.pragma_update(None, "max_page_count", previous_limit)?;
            Ok(())
        })
        .await
        .unwrap();
    let retried = receipt(run(&server, pending.clone()).await);
    assert_eq!(retried.sequence, first.sequence + 1);
    assert_eq!(receipt(run(&server, pending).await), retried);
    let after = page(run(&server, fetch(&reader, first.sequence)).await);
    assert_eq!(after.items().len(), 1);
    assert_eq!(after.items()[0].receipt, retried);
    assert_eq!(
        after.items()[0].envelope.as_bytes(),
        vec![2; MAX_ENVELOPE_BYTES]
    );
    assert_eq!(
        totals(&server).await,
        (
            before_totals.0 + MAX_ENVELOPE_BYTES as i64,
            before_totals.1 + 1
        )
    );
    server.finish().await;
}

#[tokio::test]
async fn account_deletion_revokes_mailbox_and_drains_its_bytes() {
    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let writer = capability(61);
    let reader = capability(62);
    install(&server, &owner, seed, Scope::Contact(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;
    receipt(run(&server, submit(&writer, 1, now(), vec![1; 50])).await);
    let mut channel = server.connect().await;
    let action = owner
        .directory_request(
            channel.take_context().unwrap(),
            DirectoryAction::Delete {
                expected_revision: 1,
            },
            seed,
        )
        .unwrap();
    assert_eq!(
        auth(&mut channel, 2, action).await.message,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            mestor_protocol::directory::DirectoryResponse::Deleted
        ))
    );
    assert_eq!(run(&server, fetch(&reader, 0)).await, DENIED);
    timeout(Duration::from_secs(3), async {
        while totals(&server).await != (0, 0) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    server.finish().await;
}

#[tokio::test]
async fn invitation_queue_is_bounded_without_using_the_contact_queue_budget() {
    let config = Config {
        mailbox_limits: Limits {
            queue_items: 1,
            ..Limits::default()
        },
        ..Config::default()
    };
    let server = Running::start_with(
        QualificationSetup::generate().unwrap(),
        tempfile::tempdir().unwrap(),
        config,
    )
    .await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let (invite, contact, reader, acker) = (
        capability(51),
        capability(52),
        capability(53),
        capability(54),
    );
    for (scope, cap) in [
        (Scope::Invitation(id(1)), &invite),
        (Scope::Contact(id(2)), &contact),
        (Scope::Fetch, &reader),
        (Scope::Ack, &acker),
    ] {
        install(&server, &owner, seed, scope, cap).await;
    }
    let time = now();
    assert_eq!(
        run(&server, submit(&invite, 1, time, vec![7; 16 * 1024 + 1])).await,
        FULL
    );
    for n in 1..=20 {
        receipt(run(&server, submit(&invite, n, time, vec![7])).await);
    }
    assert_eq!(run(&server, submit(&invite, 21, time, vec![7])).await, FULL);
    let text = receipt(run(&server, submit(&contact, 21, time, vec![8])).await);
    assert_eq!(
        run(&server, submit(&contact, 22, time, vec![8])).await,
        FULL
    );
    let invites = page(run(&server, fetch_invitations(&reader, 0)).await);
    assert_eq!(invites.items().len(), 20);
    let texts = page(run(&server, fetch(&reader, 0)).await);
    assert_eq!(texts.items().len(), 1);
    assert_eq!(texts.items()[0].receipt, text);
    assert_eq!(
        run(&server, ack(&acker, &invites.items()[0].receipt)).await,
        ACKED
    );
    receipt(run(&server, submit(&invite, 21, time, vec![7])).await);
    server.finish().await;
}

#[tokio::test]
async fn published_prekeys_are_claimed_once_and_retried_across_restart() {
    use mestor_protocol::prekeys::{PREKEY_BUNDLE_BYTES, PublicPrekey};

    fn bundle(key: u32, value: u8) -> PublicPrekey {
        let mut bytes = [value; PREKEY_BUNDLE_BYTES];
        bytes[..4].copy_from_slice(&key.to_be_bytes());
        bytes[4..8].copy_from_slice(&5_u32.to_be_bytes());
        PublicPrekey::new(bytes).unwrap()
    }
    fn claim(cap: &Capability, attempt: u8) -> MailboxRequest {
        MailboxRequest::ClaimPrekey {
            capability: cap.clone(),
            claim: id(attempt),
        }
    }

    let (_, setup) = QualificationSetup::generate_record().unwrap();
    let server = Running::start_with(
        QualificationSetup::read_record(setup.as_slice()).unwrap(),
        tempfile::tempdir().unwrap(),
        Config::default(),
    )
    .await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let (writer, reader) = (capability(73), capability(74));
    install(&server, &owner, seed, Scope::Invitation(id(1)), &writer).await;
    install(&server, &owner, seed, Scope::Fetch, &reader).await;

    let time = now();
    let first = bundle(1, 11);
    let publish = ManageAction::PublishPrekey {
        created_at: time,
        bundle: first.clone(),
    };
    assert_eq!(
        manage(&server, &owner, seed, publish.clone()).await,
        MANAGED
    );
    assert_eq!(run(&server, claim(&reader, 10)).await, DENIED);
    let (a, b) = tokio::join!(
        run(&server, claim(&writer, 11)),
        run(&server, claim(&writer, 12))
    );
    let won = ResponseMessage::Mailbox(MailboxResponse::ClaimedPrekey(first.clone()));
    let winner = if a == won {
        assert_eq!(b, DENIED);
        11
    } else {
        assert_eq!(a, DENIED);
        assert_eq!(b, won);
        12
    };
    let directory = server.stop().await;
    let server = Running::start_with(
        QualificationSetup::read_record(setup.as_slice()).unwrap(),
        directory,
        Config::default(),
    )
    .await;
    assert_eq!(run(&server, claim(&writer, winner)).await, won);
    assert_eq!(run(&server, claim(&writer, 13)).await, DENIED);
    assert_eq!(manage(&server, &owner, seed, publish).await, MANAGED);
    assert_eq!(run(&server, claim(&writer, 13)).await, DENIED);
    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::PublishPrekey {
                created_at: time,
                bundle: bundle(1, 12),
            }
        )
        .await,
        ResponseMessage::Error(ErrorCode::SubmissionConflict)
    );

    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::PublishPrekey {
                created_at: time,
                bundle: bundle(2, 12),
            }
        )
        .await,
        MANAGED
    );
    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::Revoke {
                digest: writer.digest()
            }
        )
        .await,
        MANAGED
    );
    server.sql("DELETE FROM prekey_bundles".to_owned()).await;
    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::PublishPrekey {
                created_at: time,
                bundle: bundle(2, 12),
            }
        )
        .await,
        ResponseMessage::Error(ErrorCode::SubmissionExpired)
    );
    assert_eq!(run(&server, claim(&writer, 14)).await, DENIED);
    assert_eq!(run(&server, claim(&writer, winner)).await, DENIED);
    server.finish().await;
}

#[tokio::test]
async fn reusable_tls_mailbox_stream_checks_revocation_for_each_request() {
    use mestor_service_channel::{MailboxConnection, MailboxConnector, MailboxFailure};
    use std::cell::Cell;

    struct Connector<'a> {
        server: &'a Running,
        connections: &'a Cell<u32>,
    }

    impl MailboxConnector for Connector<'_> {
        type Stream = TcpStream;

        async fn connect(&self) -> Result<VerifiedChannel<TcpStream>, MailboxFailure> {
            self.connections.set(self.connections.get() + 1);
            let tcp = TcpStream::connect(self.server.address)
                .await
                .map_err(|_| MailboxFailure::Offline)?;
            self.server
                .client
                .connect(tcp)
                .await
                .map_err(|_| MailboxFailure::Trust)
        }
    }

    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, seed) = enrolled.private_seeds();
    let owner = login(&server, seed, SessionScope::Device).await;
    let (writer, reader, acker) = (capability(71), capability(72), capability(73));
    let route = id(9);
    for (scope, cap) in [
        (Scope::Contact(route), &writer),
        (Scope::Fetch, &reader),
        (Scope::Ack, &acker),
    ] {
        install(&server, &owner, seed, scope, cap).await;
    }
    let connections = Cell::new(0);
    let mut mailbox = MailboxConnection::new(Connector {
        server: &server,
        connections: &connections,
    });
    let time = now();
    let mut receipts = Vec::new();
    for n in 1..=9 {
        let reply = mailbox
            .request(submit(&writer, n, time, vec![n; MAX_ENVELOPE_BYTES]))
            .await
            .unwrap();
        let MailboxResponse::Submitted(receipt) = reply else {
            panic!("expected submission receipt")
        };
        receipts.push(receipt);
    }
    let MailboxResponse::Page(first) = mailbox.request(fetch(&reader, 0)).await.unwrap() else {
        panic!("expected mailbox page")
    };
    assert!(first.more());
    assert_eq!(first.items().len(), 8);
    let MailboxResponse::Page(second) = mailbox
        .request(fetch(&reader, receipts[7].sequence))
        .await
        .unwrap()
    else {
        panic!("expected mailbox page")
    };
    assert_eq!(second.items()[0].receipt, receipts[8]);
    assert_eq!(
        mailbox.request(ack(&acker, &receipts[0])).await,
        Ok(MailboxResponse::Acked)
    );
    assert_eq!(connections.get(), 1);

    assert_eq!(
        manage(
            &server,
            &owner,
            seed,
            ManageAction::Block { contact: route }
        )
        .await,
        MANAGED
    );
    assert_eq!(
        mailbox.request(submit(&writer, 10, time, vec![1])).await,
        Err(MailboxFailure::Server(ErrorCode::MailboxUnavailable))
    );
    assert_eq!(connections.get(), 1);
    mailbox.disconnect();
    assert!(matches!(
        mailbox.request(fetch(&reader, 0)).await,
        Ok(MailboxResponse::Page(_))
    ));
    assert_eq!(connections.get(), 2);
    let mut scoped = server.connect().await;
    let signed = owner
        .mailbox_request(
            scoped.take_context().unwrap(),
            ManageAction::Revoke {
                digest: reader.digest(),
            },
            seed,
        )
        .unwrap();
    assert!(matches!(
        call(&mut scoped, fetch(&reader, 0)).await,
        ResponseMessage::Mailbox(MailboxResponse::Page(_))
    ));
    send(&mut scoped, &request(3, RequestMessage::Mailbox(signed))).await;
    assert_eq!(
        response(&mut scoped).await.message,
        ResponseMessage::Error(ErrorCode::UnexpectedMessage)
    );
    assert!(matches!(
        run(&server, fetch(&reader, 0)).await,
        ResponseMessage::Mailbox(MailboxResponse::Page(_))
    ));
    drop(mailbox);
    server.finish().await;
}

#[tokio::test]
async fn healthy_handoff_atomically_moves_the_queue_and_fences_source_access() {
    use mestor_protocol::{
        directory::DirectoryResponse,
        prekeys::{PREKEY_BUNDLE_BYTES, PublicPrekey},
    };

    async fn commit(
        server: &Running,
        recovery: &ClientSession,
        seed: &[u8; 32],
        change: &DeviceReplacement,
        digest: [u8; 32],
    ) -> ResponseMessage {
        let mut channel = server.connect().await;
        let request = recovery
            .handoff_request(
                channel.take_context().unwrap(),
                change.clone(),
                digest,
                seed,
            )
            .unwrap();
        auth(&mut channel, 2, request).await.message
    }

    let server = Running::start().await;
    let enrolled = enroll(&server).await;
    let (_, original) = enrolled.private_seeds();
    let (source, certificate) = directory::certificate(&server, original, 7).await;
    let published = ResponseMessage::Authentication(AuthenticationResponse::Directory(
        DirectoryResponse::MessagingIdentity(certificate.clone()),
    ));
    assert_eq!(
        directory::call(
            &server,
            &source,
            original,
            DirectoryAction::PublishMessaging(certificate.clone())
        )
        .await,
        published
    );
    let (writer, reader, acker) = (capability(7), capability(8), capability(9));
    install(&server, &source, original, Scope::Contact(id(7)), &writer).await;
    install(&server, &source, original, Scope::Fetch, &reader).await;
    install(&server, &source, original, Scope::Ack, &acker).await;
    let time = now();
    let message = submit(&writer, 10, time, vec![99]);
    let queued = receipt(run(&server, message.clone()).await);
    let mut bytes = [4; PREKEY_BUNDLE_BYTES];
    bytes[..8].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]);
    let bundle = PublicPrekey::new(bytes).unwrap();
    assert_eq!(
        manage(
            &server,
            &source,
            original,
            ManageAction::PublishPrekey {
                created_at: time,
                bundle: bundle.clone()
            }
        )
        .await,
        MANAGED
    );
    let claim = MailboxRequest::ClaimPrekey {
        capability: writer.clone(),
        claim: id(12),
    };
    let claimed = ResponseMessage::Mailbox(MailboxResponse::ClaimedPrekey(bundle));
    assert_eq!(run(&server, claim.clone()).await, claimed);

    let seed = &[61; 32];
    let digest = [63; 32];
    let (recovery, cancelled) = account_changes::recovery_authorization(&server, seed, 62).await;
    let prepare = |change: &DeviceReplacement, archive_digest| DirectoryAction::PrepareHandoff {
        operation: change.operation,
        expected_generation: change.expected_generation,
        destination_key: change.device_key,
        archive_digest,
    };
    assert_eq!(
        commit(&server, &recovery, seed, &cancelled, digest).await,
        AUTH_REJECTED
    );
    assert!(matches!(
        directory::call(&server, &source, original, prepare(&cancelled, digest)).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::HandoffPrepared { .. }
        ))
    ));
    assert_eq!(
        directory::call(
            &server,
            &source,
            original,
            DirectoryAction::CancelHandoff {
                operation: cancelled.operation
            }
        )
        .await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::HandoffCancelled
        ))
    );
    assert_eq!(
        commit(&server, &recovery, seed, &cancelled, digest).await,
        AUTH_REJECTED
    );
    assert_eq!(
        directory::call(&server, &source, original, prepare(&cancelled, digest)).await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    assert_eq!(
        directory::call(
            &server,
            &recovery,
            seed,
            DirectoryAction::CancelHandoff {
                operation: cancelled.operation
            }
        )
        .await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::HandoffCancelled
        ))
    );

    let (recovery, change) = account_changes::recovery_authorization(&server, seed, 64).await;
    let prepared = directory::call(&server, &source, original, prepare(&change, digest)).await;
    assert!(matches!(
        prepared,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::HandoffPrepared { .. }
        ))
    ));
    assert_eq!(
        directory::call(&server, &source, original, prepare(&change, digest)).await,
        prepared
    );
    assert_eq!(
        directory::call(&server, &source, original, prepare(&change, [65; 32])).await,
        ResponseMessage::Error(ErrorCode::RevisionConflict)
    );
    assert_eq!(
        commit(&server, &recovery, seed, &change, [65; 32]).await,
        AUTH_REJECTED
    );

    server
        .sql(
            "CREATE TRIGGER reject_handoff_receipt BEFORE INSERT ON operation_receipts
        WHEN NEW.kind = 2 BEGIN SELECT RAISE(ABORT, 'fixture'); END"
                .into(),
        )
        .await;
    assert_eq!(
        commit(&server, &recovery, seed, &change, digest).await,
        ResponseMessage::Error(ErrorCode::Internal)
    );
    assert_eq!(
        page(run(&server, fetch(&reader, 0)).await).items()[0].receipt,
        queued
    );
    assert_eq!(run(&server, claim.clone()).await, claimed);
    server
        .sql("DROP TRIGGER reject_handoff_receipt".into())
        .await;

    let mut stale_channel = server.connect().await;
    let replaced = ResponseMessage::Authentication(AuthenticationResponse::DeviceReplaced(2));
    assert_eq!(
        commit(&server, &recovery, seed, &change, digest).await,
        replaced
    );
    assert_eq!(
        commit(&server, &recovery, seed, &change, digest).await,
        replaced
    );
    assert_eq!(
        commit(&server, &recovery, seed, &change, [65; 32]).await,
        AUTH_REJECTED
    );
    assert_eq!(
        session(&server, SessionAction::Resume, &source, original).await,
        AUTH_REJECTED
    );
    assert_eq!(call(&mut stale_channel, fetch(&reader, 0)).await, DENIED);
    assert_eq!(run(&server, ack(&acker, &queued)).await, DENIED);
    assert_eq!(receipt(run(&server, message).await), queued);
    assert_eq!(run(&server, claim).await, claimed);

    let destination = login(&server, seed, SessionScope::Device).await;
    let verify = |archive_digest| DirectoryAction::VerifyHandoff {
        operation: change.operation,
        archive_digest,
    };
    assert_eq!(
        directory::call(&server, &destination, seed, verify([65; 32])).await,
        AUTH_REJECTED
    );
    assert_eq!(
        directory::call(&server, &destination, seed, verify(digest)).await,
        ResponseMessage::Authentication(AuthenticationResponse::Directory(
            DirectoryResponse::HandoffActive
        ))
    );
    let (new_reader, new_acker) = (capability(14), capability(15));
    install(&server, &destination, seed, Scope::Fetch, &new_reader).await;
    install(&server, &destination, seed, Scope::Ack, &new_acker).await;
    assert_eq!(
        page(run(&server, fetch(&new_reader, 0)).await).items()[0].receipt,
        queued
    );
    assert_eq!(run(&server, ack(&new_acker, &queued)).await, ACKED);
    assert_eq!(
        directory::call(
            &server,
            &destination,
            seed,
            DirectoryAction::PublishMessaging(certificate)
        )
        .await,
        published
    );
    server.finish().await;
}

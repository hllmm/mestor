use super::*;
use mestor_service_channel::ServiceTrust;
use opaque_ke::{ClientLogin, ClientLoginFinishParameters, ServerLogin, ServerLoginParameters};

#[path = "../../../service-channel/tests/support/mod.rs"]
mod tls_fixture;

const PASSWORD: &str = "Test only a\u{0308} passphrase \0 2026";

#[cfg(debug_assertions)]
#[test]
fn qualification_record_restores_the_same_pin_and_rejects_invalid_lengths() {
    let (pin, record) = QualificationSetup::generate_record().unwrap();
    let restored = QualificationSetup::read_record(record.as_slice()).unwrap();
    assert_eq!(restored.public_key(), pin);
    assert!(QualificationSetup::read_record(&record[..record.len() - 1]).is_err());
    assert!(QualificationSetup::read_record([0; 257].as_slice()).is_err());
}

#[cfg(all(windows, feature = "device-storage"))]
#[tokio::test]
async fn protected_enrollment_login_and_resume_use_the_vault() {
    use crate::device_storage::{DeviceVault, DpapiProtector, StoreError};
    use mestor_protocol::authentication::{
        AuthenticationRequest, AuthenticationResponse, SessionAction, SessionScope, SessionToken,
        session_proof_message,
    };

    let setup = QualificationSetup::generate().unwrap();
    let (client, server) = contexts(&setup).await;
    let enrollment = start(client, PASSWORD).unwrap();
    let reply = setup.prepare(&server, enrollment.request()).unwrap();
    let prepared = enrollment.finish(reply).unwrap();
    let finish = prepared.finish_request();
    let record = credential_record(finish).unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut vault = DeviceVault::new(root.path().into(), DpapiProtector).unwrap();
    assert!(matches!(
        prepared.persist_device(&mut vault),
        Err(AuthError::DeviceStorage(StoreError::Locked))
    ));
    vault.unlock();
    let slot = prepared.persist_device(&mut vault).unwrap();
    let (client, server) = contexts(&setup).await;
    let name = Username::new("synthetic_user").unwrap();
    let (exchange, begin) = ClientLoginExchange::start(client, name.clone(), PASSWORD).unwrap();
    let AuthenticationRequest::Begin { opaque, .. } = begin else {
        panic!("expected begin")
    };
    let (challenge, pending) = setup
        .login(server, &name, &opaque, Some((finish.account, &record)))
        .unwrap();
    let (request, completion) = exchange
        .finish_with_device(challenge, &mut vault, &slot)
        .unwrap();
    let AuthenticationRequest::Finish {
        opaque,
        device_key,
        proof,
    } = request
    else {
        panic!("expected finish")
    };
    assert_eq!(device_key, finish.device_key);
    assert_eq!(
        pending.finish(&opaque, &device_key, &proof).unwrap(),
        finish.account
    );
    let token = SessionToken::new([81; 32]).unwrap();
    let session = completion
        .accept(AuthenticationResponse::Accepted {
            scope: SessionScope::Device,
            token: token.clone(),
        })
        .unwrap();
    vault.lock();
    let (client, _) = contexts(&setup).await;
    assert!(matches!(
        session.request_with_device(client, SessionAction::Resume, &mut vault, &slot),
        Err(AuthError::DeviceStorage(StoreError::Locked))
    ));
    vault.unlock();
    let (client, server) = contexts(&setup).await;
    let request = session
        .request_with_device(client, SessionAction::Resume, &mut vault, &slot)
        .unwrap();
    let AuthenticationRequest::Session {
        action,
        token: presented,
        proof,
    } = request
    else {
        panic!("expected resume")
    };
    assert_eq!(presented, token);
    verify_device(
        &device_key,
        &session_proof_message(server.as_bytes(), action, &token),
        &proof,
    )
    .unwrap();
}

async fn contexts(setup: &QualificationSetup) -> (BoundContext, BoundContext) {
    let trust: ServiceTrust = tls_fixture::parse(&tls_fixture::record(&setup.public_key()));
    let (mut client, mut server) = tls_fixture::pair(trust).await;
    (
        client.take_context().unwrap(),
        server.take_context().unwrap(),
    )
}

fn start(binding: BoundContext, password: &str) -> Result<ClientEnrollment, AuthError> {
    ClientEnrollment::start(
        binding,
        RegistrationScope::new(FlowId::new([1; 16]).unwrap(), [2; 32]).unwrap(),
        GrantToken::new([3; 32]).unwrap(),
        Username::new("synthetic_user").unwrap(),
        password,
    )
}

#[tokio::test]
async fn later_opaque_login_recovers_only_the_ownership_seed() {
    let setup = QualificationSetup::generate().unwrap();
    let (client, server) = contexts(&setup).await;
    let enrollment = start(client, PASSWORD).unwrap();
    let reply = setup.prepare(&server, enrollment.request()).unwrap();
    let prepared = enrollment.finish(reply).unwrap();
    let finish = prepared.finish_request();
    let record = credential_record(finish).unwrap();
    let (client, server) = contexts(&setup).await;
    let mut rng = rng().unwrap();
    let login = ClientLogin::<Suite>::start(&mut rng, PASSWORD.as_bytes()).unwrap();
    let parameters = ServerLoginParameters {
        context: Some(server.as_bytes()),
        identifiers: identifiers(&finish.account),
    };
    let response = ServerLogin::start(
        &mut rng,
        &setup.0,
        Some(ServerRegistration::deserialize(&record).unwrap()),
        login.message,
        finish.account.as_bytes(),
        parameters,
    )
    .unwrap();
    let result = login
        .state
        .finish(
            &mut rng,
            PASSWORD.as_bytes(),
            response.message,
            ClientLoginFinishParameters::new(
                Some(client.as_bytes()),
                identifiers(&finish.account),
                Some(&ksf().unwrap()),
            ),
        )
        .unwrap();
    let server_result = response
        .state
        .finish(
            result.message,
            ServerLoginParameters {
                context: Some(server.as_bytes()),
                identifiers: identifiers(&finish.account),
            },
        )
        .unwrap();
    assert_eq!(server_result.session_key, result.session_key);
    client
        .verify_server_key(result.server_s_pk.serialize().as_slice())
        .unwrap();

    let recover = |service: &[u8], account, envelope: &[u8; 121]| {
        backup::decrypt(
            &result.export_key,
            service,
            account,
            &finish.ownership_key,
            envelope,
            [1, 1],
        )
    };
    let seed = recover(client.service_identity(), finish.account, &finish.backup).unwrap();
    let (owner, device) = prepared.private_seeds();
    assert_eq!(&*seed, owner);
    assert_ne!(&*seed, device);
    assert!(recover(&[0; 64], finish.account, &finish.backup).is_err());
    assert!(
        recover(
            client.service_identity(),
            FlowId::new([99; 16]).unwrap(),
            &finish.backup
        )
        .is_err()
    );
    for index in [0, 1, 44, 61, 120] {
        let mut corrupted = *finish.backup;
        corrupted[index] ^= 1;
        assert!(recover(client.service_identity(), finish.account, &corrupted).is_err());
    }
}

#[tokio::test]
async fn rejects_mismatched_pin_before_releasing_upload() {
    let setup = QualificationSetup::generate().unwrap();
    let unexpected = QualificationSetup::generate().unwrap();
    let (client, _) = contexts(&setup).await;
    let enrollment = start(client, PASSWORD).unwrap();
    let request = enrollment.request();
    let account = FlowId::new([8; 16]).unwrap();
    let wrong_response = ServerRegistration::<Suite>::start(
        &unexpected.0,
        RegistrationRequest::deserialize(request.opaque.as_bytes()).unwrap(),
        account.as_bytes(),
    )
    .unwrap();
    let response = RegisterPrepared {
        account,
        channel: request.channel,
        opaque: OpaqueMessage::new(wrong_response.message.serialize().as_slice()).unwrap(),
    };
    assert!(matches!(
        enrollment.finish(response),
        Err(AuthError::Channel)
    ));
}

#[tokio::test]
async fn password_limits_count_scalars_and_preserve_utf8_bytes() {
    let setup = QualificationSetup::generate().unwrap();
    for (input, allowed) in [
        ("é".repeat(11), false),
        ("é".repeat(12), true),
        (" ".repeat(12), true),
        ("é".repeat(512), true),
        (format!("{}x", "é".repeat(512)), false),
    ] {
        let (binding, _) = contexts(&setup).await;
        if allowed {
            let enrollment = start(binding, &input).unwrap();
            assert_eq!(enrollment.password.as_slice(), input.as_bytes());
        } else {
            assert!(matches!(
                start(binding, &input),
                Err(AuthError::PasswordPolicy)
            ));
        }
    }
}

#[tokio::test]
async fn login_keeps_legacy_minimum_and_enforces_the_utf8_byte_ceiling() {
    let setup = QualificationSetup::generate().unwrap();
    for (password, allowed) in [
        (String::new(), false),
        ("é".to_owned(), true),
        ("é".repeat(512), true),
        (format!("{}x", "é".repeat(512)), false),
    ] {
        let (binding, _) = contexts(&setup).await;
        let login = ClientLoginExchange::start(binding, Username::new("alice").unwrap(), &password);
        if allowed {
            assert!(login.is_ok());
        } else {
            assert!(matches!(login, Err(AuthError::PasswordPolicy)));
        }
    }
}

#[test]
#[ignore = "opt-in timing for the qualification Argon2id profile"]
fn qualification_ksf_measurement() {
    use opaque_ke::{hybrid_array::ArrayN, ksf::Ksf};
    use std::{hint::black_box, time::Instant};

    const RUNS: usize = 30;
    let profile = ksf().unwrap();
    let sample = |value| {
        let started = Instant::now();
        let input = black_box(ArrayN::<u8, 64>::from([value; 64]));
        black_box(profile.hash(input).unwrap());
        started.elapsed()
    };
    let first = sample(0);
    let mut repeated: [_; RUNS] = std::array::from_fn(|index| sample(index as u8 + 1));
    repeated.sort_unstable();
    let percentile = |rank: usize| repeated[(RUNS * rank).div_ceil(100) - 1].as_secs_f64() * 1000.0;
    println!(
        "MESTOR_KSF first_ms={:.3} runs={RUNS} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
        first.as_secs_f64() * 1000.0,
        percentile(50),
        percentile(95),
        percentile(99),
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(peak) = status.lines().find_map(|line| line.strip_prefix("VmHWM:"))
    {
        println!("MESTOR_KSF peak_process_rss={}", peak.trim());
    }
}

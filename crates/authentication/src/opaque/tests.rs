use super::*;
use mestor_service_channel::ServiceTrust;
use opaque_ke::{ClientLogin, ClientLoginFinishParameters, ServerLogin, ServerLoginParameters};

#[path = "../../../service-channel/tests/support/mod.rs"]
mod tls_fixture;

const PASSWORD: &str = "Test only a\u{0308} passphrase \0 2026";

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

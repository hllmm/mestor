//! Synthetic dependency acceptance checks, not a production authentication adapter.
//! All credentials are synthetic. No key material is printed on assertion failure.

use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::errors::ProtocolError;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};

struct CandidateSuite;

impl CipherSuite for CandidateSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

const PASSWORD: &[u8] = b"synthetic Mestor validation passphrase";
const ACCOUNT: &[u8] = b"synthetic-stable-account-id";
const SERVICE: &[u8] = b"synthetic-pinned-service-id";
const CONTEXT: &[u8] = b"mestor/dependency-validation/v1";

fn identifiers() -> Identifiers<'static> {
    Identifiers {
        client: Some(ACCOUNT),
        server: Some(SERVICE),
    }
}

fn ksf(iterations: u32) -> Argon2<'static> {
    // Functional test setting only: production requires ARM64 latency/memory measurements.
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19_456, iterations, 1, None).expect("valid fixture KSF parameters"),
    )
}

struct Enrollment {
    setup: ServerSetup<CandidateSuite>,
    record: Vec<u8>,
    export_key: Vec<u8>,
    server_public_key: Vec<u8>,
}

fn enroll() -> Enrollment {
    let mut rng = UnwrapErr(SysRng);
    let setup = ServerSetup::<CandidateSuite>::new(&mut rng);
    enroll_with_setup(setup)
}

fn enroll_with_setup(setup: ServerSetup<CandidateSuite>) -> Enrollment {
    let mut rng = UnwrapErr(SysRng);
    let start = ClientRegistration::<CandidateSuite>::start(&mut rng, PASSWORD).unwrap();
    let request = RegistrationRequest::deserialize(&start.message.serialize()).unwrap();
    let response = ServerRegistration::start(&setup, request, ACCOUNT).unwrap();
    let state =
        ClientRegistration::<CandidateSuite>::deserialize(&start.state.serialize()).unwrap();
    let finish = state
        .finish(
            &mut rng,
            PASSWORD,
            RegistrationResponse::deserialize(&response.message.serialize()).unwrap(),
            ClientRegistrationFinishParameters::new(identifiers(), Some(&ksf(2))),
        )
        .unwrap();
    // This pin is a synthetic trusted fixture, not service authentication over a network.
    assert!(finish.server_s_pk.serialize() == setup.keypair().public().serialize());
    let upload =
        RegistrationUpload::<CandidateSuite>::deserialize(&finish.message.serialize()).unwrap();
    Enrollment {
        setup: ServerSetup::deserialize(&setup.serialize()).unwrap(),
        record: ServerRegistration::finish(upload).serialize().to_vec(),
        export_key: finish.export_key.to_vec(),
        server_public_key: finish.server_s_pk.serialize().to_vec(),
    }
}

struct LoginOptions<'a> {
    password: &'a [u8],
    credential_id: &'a [u8],
    client_ids: Identifiers<'a>,
    client_context: &'a [u8],
    iterations: u32,
}

fn correct_options() -> LoginOptions<'static> {
    LoginOptions {
        password: PASSWORD,
        credential_id: ACCOUNT,
        client_ids: identifiers(),
        client_context: CONTEXT,
        iterations: 2,
    }
}

// Export keys leave this fixture helper only after the client verified the AKE
// and expected server key, and the server verified the client's final message.
fn login(enrollment: &Enrollment, options: LoginOptions<'_>) -> Result<Vec<u8>, ProtocolError> {
    let mut rng = UnwrapErr(SysRng);
    let start = ClientLogin::<CandidateSuite>::start(&mut rng, options.password)?;
    let response = ServerLogin::start(
        &mut rng,
        &enrollment.setup,
        Some(ServerRegistration::deserialize(&enrollment.record)?),
        CredentialRequest::deserialize(&start.message.serialize())?,
        options.credential_id,
        ServerLoginParameters {
            context: Some(CONTEXT),
            identifiers: identifiers(),
        },
    )?;
    let client = ClientLogin::<CandidateSuite>::deserialize(&start.state.serialize())?.finish(
        &mut rng,
        options.password,
        CredentialResponse::deserialize(&response.message.serialize())?,
        ClientLoginFinishParameters::new(
            Some(options.client_context),
            options.client_ids,
            Some(&ksf(options.iterations)),
        ),
    )?;
    if client.server_s_pk.serialize().as_slice() != enrollment.server_public_key {
        return Err(ProtocolError::InvalidLoginError);
    }
    let server = ServerLogin::<CandidateSuite>::deserialize(&response.state.serialize())?.finish(
        CredentialFinalization::deserialize(&client.message.serialize())?,
        ServerLoginParameters {
            context: Some(CONTEXT),
            identifiers: identifiers(),
        },
    )?;
    assert!(
        client.session_key == server.session_key,
        "client/server session mismatch"
    );
    Ok(client.export_key.to_vec())
}

#[test]
fn argon2_login_recovers_export_key_after_record_and_state_reload() {
    let enrollment = enroll();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("synthetic-password-record.bin");
    std::fs::write(&path, &enrollment.record).unwrap();
    let enrollment = Enrollment {
        record: std::fs::read(path).unwrap(),
        ..enrollment
    };
    for _ in 0..2 {
        let recovered = login(&enrollment, correct_options()).unwrap();
        assert!(
            recovered == enrollment.export_key,
            "enrollment export key was not recovered"
        );
    }
}

#[test]
fn wrong_password_is_rejected() {
    let enrollment = enroll();
    let options = LoginOptions {
        password: b"incorrect synthetic password",
        ..correct_options()
    };
    assert!(matches!(
        login(&enrollment, options),
        Err(ProtocolError::InvalidLoginError)
    ));
}

#[test]
fn mismatched_context_and_each_identity_are_rejected() {
    let enrollment = enroll();
    let mismatches = [
        LoginOptions {
            client_context: b"different-context",
            ..correct_options()
        },
        LoginOptions {
            client_ids: Identifiers {
                client: Some(b"different-account"),
                server: Some(SERVICE),
            },
            ..correct_options()
        },
        LoginOptions {
            client_ids: Identifiers {
                client: Some(ACCOUNT),
                server: Some(b"different-service"),
            },
            ..correct_options()
        },
    ];
    for options in mismatches {
        assert!(matches!(
            login(&enrollment, options),
            Err(ProtocolError::InvalidLoginError)
        ));
    }
}

#[test]
fn mismatched_ksf_and_credential_id_are_rejected() {
    let enrollment = enroll();
    let mismatches = [
        LoginOptions {
            iterations: 3,
            ..correct_options()
        },
        LoginOptions {
            credential_id: b"another-credential",
            ..correct_options()
        },
    ];
    for options in mismatches {
        assert!(matches!(
            login(&enrollment, options),
            Err(ProtocolError::InvalidLoginError)
        ));
    }
}

#[test]
fn independently_randomized_enrollments_have_different_export_keys() {
    let first = enroll();
    // Keep password, credential ID, identities, suite, KSF, OPRF seed, and
    // server key fixed. Only the registration randomness changes.
    let second = enroll_with_setup(ServerSetup::deserialize(&first.setup.serialize()).unwrap());
    assert!(
        first.export_key != second.export_key,
        "independent export keys unexpectedly equal"
    );
}

#[test]
fn unexpected_pinned_server_key_is_rejected() {
    let mut enrollment = enroll();
    enrollment.server_public_key[0] ^= 1;
    assert!(matches!(
        login(&enrollment, correct_options()),
        Err(ProtocolError::InvalidLoginError)
    ));
}

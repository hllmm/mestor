//! Synthetic OPAQUE exchanges carried over real in-memory TLS, not account APIs.
mod support;
use mestor_service_channel::{BoundContext, ServiceTrust, VerifiedChannel};
use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

struct Suite;
impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}
#[derive(Debug)]
struct Rejected;
type Result<T> = std::result::Result<T, Rejected>;
const PASSWORD: &[u8] = b"synthetic TLS-bound password; never a real credential";
const ACCOUNT: &[u8] = &[1; 32];
fn ids() -> Identifiers<'static> {
    Identifiers {
        client: Some(ACCOUNT),
        server: None,
    }
}
fn ksf() -> Argon2<'static> {
    // Functional fixture only. Production KSF adoption/phone measurements stay gated.
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(1024, 1, 1, None).unwrap(),
    )
}
fn trusted(setup: &ServerSetup<Suite>) -> ServiceTrust {
    parse(&record(setup.keypair().public().serialize().as_slice()))
}
async fn send(channel: &mut VerifiedChannel<DuplexStream>, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err(Rejected);
    }
    channel
        .write_u16(bytes.len() as u16)
        .await
        .map_err(|_| Rejected)?;
    channel.write_all(bytes).await.map_err(|_| Rejected)?;
    channel.flush().await.map_err(|_| Rejected)
}
async fn receive(channel: &mut VerifiedChannel<DuplexStream>) -> Result<Vec<u8>> {
    let len = channel.read_u16().await.map_err(|_| Rejected)? as usize;
    if !(1..=1024).contains(&len) {
        return Err(Rejected);
    }
    let mut bytes = vec![0; len];
    channel.read_exact(&mut bytes).await.map_err(|_| Rejected)?;
    Ok(bytes)
}

async fn enroll(setup: &ServerSetup<Suite>, wrong_pin: bool) -> Result<(Vec<u8>, Vec<u8>)> {
    let service = trusted(setup);
    let server_endpoint =
        mestor_service_channel::ServerEndpoint::new(service.clone(), CERT, KEY).unwrap();
    let client_trust = if wrong_pin { trust() } else { service };
    let client_endpoint = mestor_service_channel::ClientEndpoint::new(client_trust).unwrap();
    let (a, b) = tokio::io::duplex(16_384);
    let (client, server) = tokio::join!(client_endpoint.connect(a), server_endpoint.accept(b));
    let mut client = client.map_err(|_| Rejected)?;
    let mut server = server.map_err(|_| Rejected)?;
    let client_flow = async {
        let result = async {
            let context = client.take_context().map_err(|_| Rejected)?;
            let mut rng = UnwrapErr(SysRng);
            let start =
                ClientRegistration::<Suite>::start(&mut rng, PASSWORD).map_err(|_| Rejected)?;
            send(&mut client, &start.message.serialize()).await?;
            let response = RegistrationResponse::deserialize(&receive(&mut client).await?)
                .map_err(|_| Rejected)?;
            let finish = start
                .state
                .finish(
                    &mut rng,
                    PASSWORD,
                    response,
                    ClientRegistrationFinishParameters::new(ids(), Some(&ksf())),
                )
                .map_err(|_| Rejected)?;
            // Neither upload nor export material escapes this fixture on mismatch.
            context
                .verify_server_key(finish.server_s_pk.serialize().as_slice())
                .map_err(|_| Rejected)?;
            send(&mut client, &finish.message.serialize()).await?;
            Ok(finish.export_key.to_vec())
        }
        .await;
        let _ = client.close().await;
        result
    };
    let server_flow = async {
        let result = async {
            let _context = server.take_context().map_err(|_| Rejected)?;
            let request = RegistrationRequest::deserialize(&receive(&mut server).await?)
                .map_err(|_| Rejected)?;
            let response = ServerRegistration::<Suite>::start(setup, request, ACCOUNT)
                .map_err(|_| Rejected)?;
            send(&mut server, &response.message.serialize()).await?;
            let upload = RegistrationUpload::<Suite>::deserialize(&receive(&mut server).await?)
                .map_err(|_| Rejected)?;
            Ok(ServerRegistration::finish(upload).serialize().to_vec())
        }
        .await;
        let _ = server.close().await;
        result
    };
    let (export, record) = tokio::join!(client_flow, server_flow);
    Ok((record?, export?))
}

async fn login(
    setup: &ServerSetup<Suite>,
    record: &[u8],
    other_context: Option<BoundContext>,
) -> Result<Vec<u8>> {
    let (mut client, mut server) = pair(trusted(setup)).await;
    let client_flow = async {
        let result = async {
            let channel_context = client.take_context().map_err(|_| Rejected)?;
            let context = other_context.as_ref().unwrap_or(&channel_context);
            let mut rng = UnwrapErr(SysRng);
            let start = ClientLogin::<Suite>::start(&mut rng, PASSWORD).map_err(|_| Rejected)?;
            send(&mut client, &start.message.serialize()).await?;
            let response = CredentialResponse::deserialize(&receive(&mut client).await?)
                .map_err(|_| Rejected)?;
            let finish = start
                .state
                .finish(
                    &mut rng,
                    PASSWORD,
                    response,
                    ClientLoginFinishParameters::new(Some(context.as_bytes()), ids(), Some(&ksf())),
                )
                .map_err(|_| Rejected)?;
            context
                .verify_server_key(finish.server_s_pk.serialize().as_slice())
                .map_err(|_| Rejected)?;
            send(&mut client, &finish.message.serialize()).await?;
            Ok((finish.export_key.to_vec(), finish.session_key.to_vec()))
        }
        .await;
        let _ = client.close().await;
        result
    };
    let server_flow = async {
        let result = async {
            let context = server.take_context().map_err(|_| Rejected)?;
            let parameters = || ServerLoginParameters {
                context: Some(context.as_bytes()),
                identifiers: ids(),
            };
            let mut rng = UnwrapErr(SysRng);
            let request = CredentialRequest::deserialize(&receive(&mut server).await?)
                .map_err(|_| Rejected)?;
            let response = ServerLogin::<Suite>::start(
                &mut rng,
                setup,
                Some(ServerRegistration::deserialize(record).map_err(|_| Rejected)?),
                request,
                ACCOUNT,
                parameters(),
            )
            .map_err(|_| Rejected)?;
            send(&mut server, &response.message.serialize()).await?;
            let finalization = CredentialFinalization::deserialize(&receive(&mut server).await?)
                .map_err(|_| Rejected)?;
            let finish = response
                .state
                .finish(finalization, parameters())
                .map_err(|_| Rejected)?;
            Ok(finish.session_key.to_vec())
        }
        .await;
        let _ = server.close().await;
        result
    };
    let (client, server) = tokio::join!(client_flow, server_flow);
    let (export, key) = client?;
    if key != server? {
        return Err(Rejected);
    }
    Ok(export)
}

#[tokio::test]
async fn registration_and_login_on_fresh_verified_tls_recover_the_export_key() {
    let setup = ServerSetup::<Suite>::new(&mut UnwrapErr(SysRng));
    let (record, export) = enroll(&setup, false).await.unwrap();
    let recovered = login(&setup, &record, None).await.unwrap();
    assert!(
        export == recovered,
        "export key changed between enrollment and login"
    );
}

#[tokio::test]
async fn relaying_a_context_from_another_valid_tls_connection_fails_opaque() {
    let setup = ServerSetup::<Suite>::new(&mut UnwrapErr(SysRng));
    let (record, _) = enroll(&setup, false).await.unwrap();
    let (mut other, peer) = pair(trusted(&setup)).await;
    let wrong_context = other.take_context().unwrap();
    let _ = tokio::join!(other.close(), peer.close());
    assert!(login(&setup, &record, Some(wrong_context)).await.is_err());
}

#[tokio::test]
async fn valid_tls_with_unexpected_opaque_key_releases_no_registration_upload_or_export() {
    let setup = ServerSetup::<Suite>::new(&mut UnwrapErr(SysRng));
    assert!(enroll(&setup, true).await.is_err());
}

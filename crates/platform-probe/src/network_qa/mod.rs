//! Debug-only native lifecycle qualification, not the production client core.
pub mod lifecycle;
pub(crate) mod revision;
#[cfg(windows)]
pub mod windows_power;

use lifecycle::{Activity, Check, Control};
use mestor_embedded_tor::{EmbeddedTor, OnionService, TorConfig, TorError};
use mestor_protocol::{
    account::FlowId,
    captcha::{CaptchaRequest, CaptchaResponse, ChallengeImages, RegistrationScope},
    error::ErrorCode,
    frame::{
        Request, RequestId, RequestMessage, ResponseMessage, decode_response, encode_request,
        validate_body_length,
    },
};
use mestor_service_channel::{ClientEndpoint, ServiceTrust};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
};

pub(crate) const BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/qa-service-trust.json"));

#[derive(Clone, serde::Serialize)]
pub struct Snapshot {
    #[serde(skip)]
    pub activity: Activity,
    pub generation: u64,
    pub state: &'static str,
    pub error: Option<&'static str>,
    pub tor_instances: u64,
    pub attempts: u64,
    pub successes: u64,
    #[serde(skip)]
    pub images: Option<ChallengeImages>,
}
impl Snapshot {
    pub fn text(&self) -> String {
        format!(
            "Onion: {}{} · checks {}/{} · generation {}",
            self.state,
            self.error.map(|s| format!(" ({s})")).unwrap_or_default(),
            self.successes,
            self.attempts,
            self.generation
        )
    }
}

pub struct Worker {
    control: Control,
    done: std::sync::mpsc::Receiver<()>,
}
impl Worker {
    pub fn start(
        parent: PathBuf,
        control: Control,
        rx: watch::Receiver<Activity>,
        view: impl Fn(Snapshot) + Send + 'static,
    ) -> Result<Self, &'static str> {
        let (done_tx, done) = std::sync::mpsc::sync_channel(1);
        let worker_control = control.clone();
        std::thread::Builder::new()
            .name("mestor-qa-network".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => {
                        runtime.block_on(run(parent, worker_control, rx, &view));
                        runtime.shutdown_timeout(Duration::from_secs(1));
                    }
                    Err(_) => view(Snapshot {
                        activity: worker_control.current(),
                        generation: worker_control.current().generation,
                        state: "setup-failed",
                        error: Some("runtime"),
                        tor_instances: 0,
                        attempts: 0,
                        successes: 0,
                        images: None,
                    }),
                }
                let _ = done_tx.send(());
            })
            .map_err(|_| "worker-start")?;
        Ok(Self { control, done })
    }
    pub fn finish(self) -> Result<(), &'static str> {
        self.control.stop();
        self.done
            .recv_timeout(Duration::from_secs(3))
            .map_err(|_| "worker-shutdown")
    }
}

async fn emit(
    root: &Path,
    control: &Control,
    snapshot: Snapshot,
    view: &impl Fn(Snapshot),
) -> Result<(), &'static str> {
    if !control.is_current(snapshot.activity) {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&snapshot).map_err(|_| "status-record")?;
    let root = root.to_path_buf();
    let recorded = tokio::task::spawn_blocking(move || {
        if bytes.len() > 1024 {
            return Err("status-record");
        }
        std::fs::write(root.join("native-status.tmp"), bytes).map_err(|_| "status-record")?;
        std::fs::rename(
            root.join("native-status.tmp"),
            root.join("native-status.json"),
        )
        .map_err(|_| "status-record")
    })
    .await
    .map_err(|_| "status-record")
    .and_then(|value| value);
    if recorded.is_err() {
        if control.is_current(snapshot.activity) {
            let mut failed = snapshot.clone();
            failed.state = "failed";
            failed.error = Some("status-record");
            view(failed);
        }
        return Err("status-record");
    }
    if control.is_current(snapshot.activity) {
        view(snapshot);
    }
    Ok(())
}

async fn run(
    parent: PathBuf,
    control: Control,
    mut rx: watch::Receiver<Activity>,
    view: &impl Fn(Snapshot),
) {
    let setup = async {
        let trust = ServiceTrust::from_json(BUNDLE).map_err(|_| "trusted-bundle")?;
        let service =
            OnionService::new(trust.hostname(), trust.port()).map_err(|_| "trusted-onion")?;
        let endpoint = ClientEndpoint::new(trust.clone()).map_err(|_| "trusted-ca")?;
        let (root, accepted) = tokio::task::spawn_blocking(move || {
            // Canonicalize only the OS-supplied, trusted app parent. Android's
            // /data/user/0 alias otherwise trips the adapter's no-symlink policy.
            let root = parent
                .canonicalize()
                .map_err(|_| "private-parent")?
                .join("mestor-network-qa");
            check_creation_policy()?;
            mestor_embedded_tor::prepare_storage_root(&root).map_err(|_| "private-storage")?;
            let accepted = revision::accept(&root.join("trust-revision.sqlite"), &trust, BUNDLE);
            Ok::<_, &'static str>((root, accepted))
        })
        .await
        .map_err(|_| "private-storage")??;
        if let Err(error) = accepted {
            let state = control.current();
            let _ = emit(
                &root,
                &control,
                Snapshot {
                    activity: state,
                    generation: state.generation,
                    state: "setup-failed",
                    error: Some(error),
                    tor_instances: 0,
                    attempts: 0,
                    successes: 0,
                    images: None,
                },
                view,
            )
            .await;
            return Err(error);
        }
        if control.current().stopped {
            return Err("stopped");
        }
        let config = TorConfig::new(service, root.clone()).map_err(|_| "private-storage")?;
        let client = EmbeddedTor::new(config)
            .await
            .map_err(|_| "tor-initialization")?;
        Ok::<_, &'static str>((root, client, endpoint))
    }
    .await;
    let (root, client, endpoint) = match setup {
        Ok(value) => value,
        Err(error) => {
            let state = control.current();
            view(Snapshot {
                activity: state,
                generation: state.generation,
                state: "setup-failed",
                error: Some(error),
                tor_instances: 0,
                attempts: 0,
                successes: 0,
                images: None,
            });
            return;
        }
    };
    let (mut attempts, mut successes) = (0u64, 0u64);
    let mut pending = None;
    loop {
        let state = *rx.borrow_and_update();
        client.set_background(!state.active());
        let snapshot = |phase, error, attempts, successes| Snapshot {
            activity: state,
            generation: state.generation,
            state: phase,
            error,
            tor_instances: 1,
            attempts,
            successes,
            images: None,
        };
        if state.stopped {
            let _ = emit(
                &root,
                &control,
                snapshot("stopped", None, attempts, successes),
                view,
            )
            .await;
            break;
        }
        if !state.active() {
            pending = None;
            if emit(
                &root,
                &control,
                snapshot("paused", None, attempts, successes),
                view,
            )
            .await
            .is_err()
            {
                break;
            }
        } else {
            attempts = attempts.saturating_add(1);
            if emit(
                &root,
                &control,
                snapshot("connecting", None, attempts, successes),
                view,
            )
            .await
            .is_err()
            {
                break;
            }
            if !matches!(state.check, Check::Solve(_)) {
                pending = None;
            }
            let result = lifecycle::attempt(
                &mut rx,
                perform_check(&client, &endpoint, state, pending.as_ref()),
            )
            .await;
            if !control.is_current(state) {
                continue;
            }
            let outcome = match result {
                None => continue,
                Some(Ok(CheckResult::Ping)) => {
                    successes = successes.saturating_add(1);
                    snapshot("connected", None, attempts, successes)
                }
                Some(Ok(CheckResult::Challenge(scope, images))) => {
                    successes = successes.saturating_add(1);
                    pending = Some((scope, images.id));
                    Snapshot {
                        images: Some(images),
                        ..snapshot("captcha-challenge", None, attempts, successes)
                    }
                }
                Some(Ok(CheckResult::Granted)) => {
                    successes = successes.saturating_add(1);
                    pending = None;
                    snapshot("captcha-granted", None, attempts, successes)
                }
                Some(Ok(CheckResult::Rejected)) => {
                    snapshot("captcha-rejected", None, attempts, successes)
                }
                Some(Err(error)) => snapshot("failed", Some(error), attempts, successes),
            };
            if emit(&root, &control, outcome, view).await.is_err() {
                break;
            }
        }
        if rx.changed().await.is_err() {
            break;
        }
    }
}

pub(crate) fn check_creation_policy() -> Result<(), &'static str> {
    #[cfg(target_os = "android")]
    {
        use std::io::Read;
        let mut status = String::new();
        std::fs::File::open("/proc/self/status")
            .map_err(|_| "creation-policy")?
            .take(16_384)
            .read_to_string(&mut status)
            .map_err(|_| "creation-policy")?;
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("Umask:"))
            .and_then(|s| u32::from_str_radix(s.trim(), 8).ok())
            .ok_or("creation-policy")?;
        if mask & 0o077 != 0o077 {
            return Err("creation-policy");
        }
    }
    Ok(())
}

enum CheckResult {
    Ping,
    Challenge(RegistrationScope, ChallengeImages),
    Granted,
    Rejected,
}

async fn perform_check(
    client: &EmbeddedTor,
    endpoint: &ClientEndpoint,
    state: Activity,
    pending: Option<&(RegistrationScope, FlowId)>,
) -> Result<CheckResult, &'static str> {
    let mut requested_scope = None;
    let message = match state.check {
        Check::Ping => RequestMessage::Ping {
            nonce: state.generation,
        },
        Check::Challenge => {
            let mut operation = [0; 16];
            let mut nonce = [0; 32];
            getrandom::fill(&mut operation).map_err(|_| "entropy")?;
            getrandom::fill(&mut nonce).map_err(|_| "entropy")?;
            let scope =
                RegistrationScope::new(FlowId::new(operation).map_err(|_| "entropy")?, nonce)
                    .map_err(|_| "entropy")?;
            requested_scope = Some(scope.clone());
            RequestMessage::Captcha(CaptchaRequest::Start(scope))
        }
        Check::Solve(turn) => {
            let (scope, challenge) = pending.ok_or("challenge-unavailable")?;
            RequestMessage::Captcha(CaptchaRequest::Solve {
                scope: scope.clone(),
                challenge: *challenge,
                turn,
            })
        }
    };
    match (state.check, roundtrip(client, endpoint, message).await?) {
        (Check::Ping, ResponseMessage::Pong { nonce }) if nonce == state.generation => {
            Ok(CheckResult::Ping)
        }
        (Check::Challenge, ResponseMessage::Captcha(CaptchaResponse::Challenge(images))) => Ok(
            CheckResult::Challenge(requested_scope.ok_or("response")?, images),
        ),
        (Check::Solve(_), ResponseMessage::Captcha(CaptchaResponse::Granted(_))) => {
            Ok(CheckResult::Granted)
        }
        (Check::Solve(_), ResponseMessage::Error(ErrorCode::CaptchaRejected)) => {
            Ok(CheckResult::Rejected)
        }
        (_, ResponseMessage::Error(ErrorCode::Busy)) => Err("server-busy"),
        (_, ResponseMessage::Error(ErrorCode::OperationUnavailable)) => {
            Err("operation-unavailable")
        }
        _ => Err("response"),
    }
}

async fn roundtrip(
    client: &EmbeddedTor,
    endpoint: &ClientEndpoint,
    message: RequestMessage,
) -> Result<ResponseMessage, &'static str> {
    let mut channel = client
        .connect_authenticated(endpoint)
        .await
        .map_err(error_label)?;
    let _binding = channel.take_context().map_err(|_| "channel-context")?;
    let exchange = async {
        let mut final_response = None;
        for (id, message) in [
            (
                1,
                RequestMessage::Hello {
                    min_minor: 0,
                    max_minor: 0,
                },
            ),
            (2, message),
        ] {
            let request = Request::new(RequestId::new(id).map_err(|_| "frame")?, message);
            channel
                .write_all(&encode_request(&request).map_err(|_| "frame")?)
                .await
                .map_err(|_| "write")?;
            channel.flush().await.map_err(|_| "write")?;
            let length = channel.read_u32().await.map_err(|_| "read")? as usize;
            validate_body_length(length).map_err(|_| "frame")?;
            let mut frame = vec![0; length + 4];
            frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
            channel
                .read_exact(&mut frame[4..])
                .await
                .map_err(|_| "read")?;
            let response = decode_response(&frame).map_err(|_| "frame")?;
            if response.request_id != id
                || (id == 1 && !matches!(response.message, ResponseMessage::Hello { .. }))
            {
                return Err("response");
            }
            if id == 2 {
                final_response = Some(response.message);
            }
        }
        final_response.ok_or("response")
    };
    let result = tokio::time::timeout(Duration::from_secs(30), exchange)
        .await
        .map_err(|_| "exchange-timeout")?;
    let closed = channel.close().await.map_err(|_| "channel-close");
    result.and_then(|response| closed.map(|()| response))
}

fn error_label(error: TorError) -> &'static str {
    match error {
        TorError::BootstrapTimeout => "bootstrap-timeout",
        TorError::Bootstrap => "bootstrap",
        TorError::ConnectTimeout => "connect-timeout",
        TorError::Connect => "connect",
        TorError::ServiceChannel(mestor_service_channel::ChannelError::CertificateRejected) => {
            "certificate-rejected"
        }
        TorError::ServiceChannel(_) => "service-channel",
        _ => "transport",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_worker_initializes_once_and_stops_without_an_onion_attempt() {
        let parent = tempfile::tempdir().unwrap();
        let (control, receiver) = Control::new(false);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = Worker::start(
            parent.path().to_path_buf(),
            control,
            receiver,
            move |state| {
                tx.send(state).unwrap();
            },
        )
        .unwrap();
        let paused = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(paused.state, "paused");
        assert_eq!(
            (paused.tor_instances, paused.attempts, paused.successes),
            (1, 0, 0)
        );
        worker.finish().unwrap();
        let stopped = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(stopped.state, "stopped");
        assert_eq!(
            (stopped.tor_instances, stopped.attempts, stopped.successes),
            (1, 0, 0)
        );
    }
}

//! Bounded loopback dispatcher for the TLS shell and registration challenges.
#[cfg(feature = "account-service")]
mod account_changes;
pub mod captcha;
pub mod config;
pub mod db;
#[cfg(feature = "account-service")]
mod directory;
#[cfg(feature = "account-service")]
mod login;
pub mod mailbox;
#[cfg(feature = "account-service")]
pub mod registration;
pub mod transport;

#[cfg(all(feature = "registration-qualification", not(debug_assertions)))]
compile_error!("synthetic registration qualification requires a debug build");
// Rustdoc parses the library with debug assertions even for release doctests.
#[cfg(all(
    feature = "release-accounts",
    any(all(debug_assertions, not(doctest)), not(unix))
))]
compile_error!("release accounts require a Unix release build");
#[cfg(all(feature = "release-accounts", feature = "registration-qualification"))]
compile_error!("release accounts and synthetic account qualification are mutually exclusive");

use captcha::{CONNECTION_CAPTCHA_BUDGET, CaptchaService};
use config::Config;
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::{CURRENT_VERSION, Response, ResponseMessage};
use mestor_protocol::session::{ConnectionSession, ConnectionState, Dispatch};
use mestor_service_channel::{ChannelError, ServerEndpoint};
#[cfg(feature = "account-service")]
use registration::{QualificationSession, RegistrationService};
use std::future::Future;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinError, JoinSet};
use tokio::time::timeout;
use tracing::instrument::WithSubscriber;
use transport::{ReadFailure, read_request, write_response};

#[derive(Clone, Copy, Debug, Default)]
pub struct ServerReport {
    pub accepted: u64,
    pub rejected_at_capacity: u64,
    pub completed: u64,
    pub peak_tasks: usize,
    pub protocol_errors: u64,
    pub timeouts: u64,
    pub transport_errors: u64,
    pub tls_errors: u64,
    pub task_failures: u64,
    pub aborted: u64,
}
#[derive(Default)]
struct ConnectionReport {
    protocol_errors: u64,
    timeouts: u64,
    transport_errors: u64,
    tls_errors: u64,
}

#[derive(Clone, Default)]
struct Services {
    captcha: Option<Arc<CaptchaService>>,
    #[cfg(feature = "account-service")]
    registration: Option<Arc<RegistrationService>>,
}
impl ServerReport {
    fn collect(&mut self, outcome: Result<ConnectionReport, JoinError>) {
        match outcome {
            Ok(report) => {
                self.completed = self.completed.saturating_add(1);
                self.protocol_errors = self.protocol_errors.saturating_add(report.protocol_errors);
                self.timeouts = self.timeouts.saturating_add(report.timeouts);
                self.transport_errors = self
                    .transport_errors
                    .saturating_add(report.transport_errors);
                self.tls_errors = self.tls_errors.saturating_add(report.tls_errors);
            }
            Err(error) if error.is_cancelled() => self.aborted = self.aborted.saturating_add(1),
            Err(_) => self.task_failures = self.task_failures.saturating_add(1),
        }
    }
}

async fn connection(
    stream: TcpStream,
    config: Config,
    mut stop: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
    tls: Option<ServerEndpoint>,
    services: Services,
) -> ConnectionReport {
    let _permit = permit;
    if let Some(endpoint) = tls {
        let accepted = tokio::select! {
            biased;
            _ = stop.changed() => return ConnectionReport::default(),
            result = endpoint.accept(stream) => result,
        };
        let mut stream = match accepted {
            Ok(stream) => stream,
            Err(error) => {
                return ConnectionReport {
                    tls_errors: 1,
                    timeouts: u64::from(error == ChannelError::Timeout),
                    ..ConnectionReport::default()
                };
            }
        };
        #[cfg(feature = "account-service")]
        let registration = match services.registration {
            Some(service) => match stream.take_context() {
                Ok(binding) => Some(service.session(binding)),
                Err(_) => {
                    return ConnectionReport {
                        tls_errors: 1,
                        ..ConnectionReport::default()
                    };
                }
            },
            None => None,
        };
        let report = protocol_connection(
            &mut stream,
            config,
            stop,
            services.captcha,
            #[cfg(feature = "account-service")]
            registration,
        )
        .await;
        let _ = stream.close().await;
        return report;
    }
    protocol_connection(
        stream,
        config,
        stop,
        None,
        #[cfg(feature = "account-service")]
        None,
    )
    .await
}

async fn protocol_connection(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    config: Config,
    mut stop: watch::Receiver<bool>,
    captcha: Option<Arc<CaptchaService>>,
    #[cfg(feature = "account-service")] mut registration: Option<QualificationSession>,
) -> ConnectionReport {
    let mut report = ConnectionReport::default();
    let mut session = ConnectionSession::new(config.max_requests);
    let mut captcha_budget = CONNECTION_CAPTCHA_BUDGET;
    loop {
        let (dispatch, read_failed) = tokio::select! {
            biased;
            _ = stop.changed() => return report,
            incoming = timeout(config.frame_timeout, read_request(&mut stream)) => match incoming {
                Ok(Ok(Some(request))) => (session.route(request), false),
                Ok(Ok(None)) => return report,
                Ok(Err(ReadFailure::Wire { code, request_id })) =>
                    (Dispatch::Reply(Response::error(request_id, code)), true),
                Ok(Err(ReadFailure::Io(_))) => { report.transport_errors += 1; return report; }
                Err(_) => (Dispatch::Reply(Response::error(0, ErrorCode::Timeout)), true),
            }
        };
        #[cfg(feature = "account-service")]
        let mut registration_done = false;
        #[cfg(not(feature = "account-service"))]
        let registration_done = false;
        #[cfg(feature = "account-service")]
        let dispatch = if !read_failed
            && registration
                .as_ref()
                .is_some_and(QualificationSession::awaiting_finish)
        {
            match dispatch {
                Dispatch::Reply(response) => {
                    registration_done = true;
                    if matches!(response.message, ResponseMessage::Error(_)) {
                        Dispatch::Reply(response)
                    } else {
                        Dispatch::Reply(Response::error(
                            response.request_id,
                            ErrorCode::UnexpectedMessage,
                        ))
                    }
                }
                Dispatch::Captcha { request_id, .. } | Dispatch::Mailbox { request_id, .. } => {
                    registration_done = true;
                    Dispatch::Reply(Response::error(request_id, ErrorCode::UnexpectedMessage))
                }
                Dispatch::Registration { .. } | Dispatch::Authentication { .. } => dispatch,
            }
        } else {
            dispatch
        };
        let response = match dispatch {
            Dispatch::Reply(response) => response,
            Dispatch::Captcha {
                request_id,
                request,
            } => {
                let result = match &captcha {
                    None => Err(ErrorCode::OperationUnavailable),
                    Some(_) if captcha_budget == 0 => Err(ErrorCode::Busy),
                    Some(service) => {
                        captcha_budget -= 1;
                        tokio::select! {
                            biased;
                            _ = stop.changed() => return report,
                            result = timeout(config.frame_timeout, service.handle(request)) =>
                                result.unwrap_or(Err(ErrorCode::Timeout)),
                        }
                    }
                };
                match result {
                    Ok(message) => Response {
                        request_id,
                        version: CURRENT_VERSION,
                        message: ResponseMessage::Captcha(message),
                    },
                    Err(code) => Response::error(request_id, code),
                }
            }
            Dispatch::Registration {
                request_id,
                request,
            } => {
                #[cfg(feature = "account-service")]
                if let Some(registration) = registration.as_mut() {
                    let result = tokio::select! {
                        biased;
                        _ = stop.changed() => return report,
                        result = timeout(config.frame_timeout, registration.handle(request)) =>
                            result.unwrap_or(Err(ErrorCode::Timeout)),
                    };
                    registration_done = !registration.awaiting_finish();
                    match result {
                        Ok(message) => Response {
                            request_id,
                            version: CURRENT_VERSION,
                            message: ResponseMessage::Registration(message),
                        },
                        Err(code) => Response::error(request_id, code),
                    }
                } else {
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
                #[cfg(not(feature = "account-service"))]
                {
                    drop(request);
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
            }
            Dispatch::Authentication {
                request_id,
                request,
            } => {
                #[cfg(feature = "account-service")]
                if let Some(qualification) = registration.as_mut() {
                    let result = tokio::select! {
                        biased;
                        _ = stop.changed() => return report,
                        result = timeout(config.frame_timeout, qualification.authenticate(request)) =>
                            result.unwrap_or(Err(ErrorCode::Timeout)),
                    };
                    registration_done = !qualification.awaiting_finish();
                    match result {
                        Ok(message) => Response {
                            request_id,
                            version: CURRENT_VERSION,
                            message: ResponseMessage::Authentication(message),
                        },
                        Err(code) => Response::error(request_id, code),
                    }
                } else {
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
                #[cfg(not(feature = "account-service"))]
                {
                    drop(request);
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
            }
            Dispatch::Mailbox {
                request_id,
                request,
            } => {
                #[cfg(feature = "account-service")]
                if let Some(qualification) = registration.as_mut() {
                    let result = tokio::select! {
                        biased;
                        _ = stop.changed() => return report,
                        result = timeout(config.frame_timeout, qualification.mailbox(config.mailbox_limits, request)) =>
                            result.unwrap_or(Err(ErrorCode::Timeout)),
                    };
                    registration_done = !qualification.mailbox_only();
                    match result {
                        Ok(message) => Response {
                            request_id,
                            version: CURRENT_VERSION,
                            message: ResponseMessage::Mailbox(message),
                        },
                        Err(code) => Response::error(request_id, code),
                    }
                } else {
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
                #[cfg(not(feature = "account-service"))]
                {
                    drop(request);
                    Response::error(request_id, ErrorCode::OperationUnavailable)
                }
            }
        };
        // Wire/read errors are produced outside the session and close the stream.
        let close = read_failed
            || registration_done
            || session.state() == ConnectionState::Closed
            || matches!(response.message, ResponseMessage::Error(ErrorCode::Timeout));
        match response.message {
            ResponseMessage::Error(ErrorCode::Timeout) => report.timeouts += 1,
            ResponseMessage::Error(
                ErrorCode::CaptchaRejected
                | ErrorCode::RegistrationRejected
                | ErrorCode::AuthenticationRejected
                | ErrorCode::DirectoryUnavailable
                | ErrorCode::RevisionConflict
                | ErrorCode::UsernameUnavailable
                | ErrorCode::MailboxUnavailable
                | ErrorCode::MailboxQuota
                | ErrorCode::SubmissionConflict
                | ErrorCode::SubmissionExpired
                | ErrorCode::Busy,
            ) => {}
            ResponseMessage::Error(_) => report.protocol_errors += 1,
            _ => {}
        }
        let written = tokio::select! {
            biased;
            _ = stop.changed() => return report,
            written = timeout(config.frame_timeout, write_response(&mut stream, &response)) => written,
        };
        match written {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                report.transport_errors += 1;
                return report;
            }
            Err(_) => {
                report.timeouts += 1;
                return report;
            }
        }
        if close {
            return report;
        }
    }
}

/// One task per admitted connection, no per-request task or application queue.
/// Completed tasks are reaped before admitting more, keeping JoinSet bounded too.
pub async fn serve(
    listener: TcpListener,
    config: Config,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    // Legacy A1 test API. It has no account implementation and is not used by
    // the executable. Future account dispatch must require a verified channel.
    serve_inner(listener, config, None, Services::default(), shutdown).await
}

pub async fn serve_tls(
    listener: TcpListener,
    config: Config,
    endpoint: ServerEndpoint,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    serve_inner(
        listener,
        config,
        Some(endpoint),
        Services::default(),
        shutdown,
    )
    .await
}

pub async fn serve_tls_with_captcha(
    listener: TcpListener,
    config: Config,
    endpoint: ServerEndpoint,
    captcha: CaptchaService,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    serve_inner(
        listener,
        config,
        Some(endpoint),
        Services {
            captcha: Some(Arc::new(captcha)),
            #[cfg(feature = "account-service")]
            registration: None,
        },
        shutdown,
    )
    .await
}

/// Private synthetic qualification entry point. The executable never calls it.
#[cfg(feature = "account-service")]
pub async fn serve_tls_with_registration(
    listener: TcpListener,
    config: Config,
    endpoint: ServerEndpoint,
    registration: RegistrationService,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    if endpoint.trust().opaque_server_key() != &registration.public_key() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "qualification setup does not match the service pin",
        ));
    }
    let registration = Arc::new(registration);
    let limits = config.mailbox_limits;
    serve_inner(
        listener,
        config,
        Some(endpoint),
        Services {
            captcha: Some(Arc::new(registration.captcha())),
            registration: Some(Arc::clone(&registration)),
        },
        registration.cleanup_until(shutdown, limits),
    )
    .await
}

async fn serve_inner(
    listener: TcpListener,
    config: Config,
    tls: Option<ServerEndpoint>,
    services: Services,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    config.validate().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid server configuration",
        )
    })?;
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "listener must bind loopback",
        ));
    }
    let permits = Arc::new(Semaphore::new(config.max_connections));
    let (stop, stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let mut report = ServerReport::default();
    let mut accept_error = None;
    tokio::pin!(shutdown);
    tracing::info!(
        max_connections = config.max_connections,
        "server shell started"
    );
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(outcome) = tasks.join_next(), if !tasks.is_empty() => report.collect(outcome),
            accepted = listener.accept() => {
                let (stream, _) = match accepted { Ok(value) => value, Err(error) => { accept_error = Some(error); break; } };
                report.accepted = report.accepted.saturating_add(1);
                // A permit can be released just before its completed task is
                // observable by join_next. Bound retained task records as well.
                if tasks.len() >= config.max_connections {
                    report.rejected_at_capacity = report.rejected_at_capacity.saturating_add(1);
                    drop(stream);
                    continue;
                }
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => { report.rejected_at_capacity = report.rejected_at_capacity.saturating_add(1); drop(stream); continue; }
                };
                if stream.set_nodelay(true).is_err() { report.transport_errors = report.transport_errors.saturating_add(1); continue; }
                tasks.spawn(connection(stream, config.clone(), stop_rx.clone(), permit, tls.clone(), services.clone()).with_current_subscriber());
                report.peak_tasks = report.peak_tasks.max(tasks.len());
            }
        }
    }
    drop(listener);
    let _ = stop.send(true);
    let graceful = async {
        while let Some(outcome) = tasks.join_next().await {
            report.collect(outcome);
        }
    };
    if timeout(config.shutdown_grace, graceful).await.is_err() {
        tasks.abort_all();
        while let Some(outcome) = tasks.join_next().await {
            report.collect(outcome);
        }
    }
    tracing::info!(
        completed = report.completed,
        rejected = report.rejected_at_capacity,
        protocol_errors = report.protocol_errors,
        timeouts = report.timeouts,
        task_failures = report.task_failures,
        tls_errors = report.tls_errors,
        transport_errors = report.transport_errors,
        "server shell stopped"
    );
    match accept_error {
        Some(error) => Err(error),
        None => Ok(report),
    }
}

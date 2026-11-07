//! A1 bounded loopback dispatcher; account operations never authenticate a peer.
pub mod config;
pub mod db;
pub mod transport;

use config::Config;
use mestor_protocol::error::ErrorCode;
use mestor_protocol::frame::Response;
use mestor_protocol::session::{ConnectionSession, ConnectionState};
use mestor_service_channel::{ChannelError, ServerEndpoint};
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
        // A5 must retain/take this connection's one-use context in its saved
        // authentication exchange. This shell still disables every account op.
        let report = protocol_connection(&mut stream, config, stop).await;
        let _ = stream.close().await;
        return report;
    }
    protocol_connection(stream, config, stop).await
}

async fn protocol_connection(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    config: Config,
    mut stop: watch::Receiver<bool>,
) -> ConnectionReport {
    let mut report = ConnectionReport::default();
    let mut session = ConnectionSession::new(config.max_requests);
    loop {
        let (response, close) = tokio::select! {
            biased;
            _ = stop.changed() => return report,
            incoming = timeout(config.frame_timeout, read_request(&mut stream)) => match incoming {
                Ok(Ok(Some(request))) => {
                    let response = session.handle(request);
                    if matches!(response.message, mestor_protocol::frame::ResponseMessage::Error(_)) { report.protocol_errors += 1; }
                    (response, session.state() == ConnectionState::Closed)
                }
                Ok(Ok(None)) => return report,
                Ok(Err(ReadFailure::Wire { code, request_id })) => {
                    report.protocol_errors += 1; (Response::error(request_id, code), true)
                }
                Ok(Err(ReadFailure::Io(_))) => { report.transport_errors += 1; return report; }
                Err(_) => { report.timeouts += 1; (Response::error(0, ErrorCode::Timeout), true) }
            }
        };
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
    serve_inner(listener, config, None, shutdown).await
}

pub async fn serve_tls(
    listener: TcpListener,
    config: Config,
    endpoint: ServerEndpoint,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<ServerReport> {
    serve_inner(listener, config, Some(endpoint), shutdown).await
}

async fn serve_inner(
    listener: TcpListener,
    config: Config,
    tls: Option<ServerEndpoint>,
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
                tasks.spawn(connection(stream, config.clone(), stop_rx.clone(), permit, tls.clone()).with_current_subscriber());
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

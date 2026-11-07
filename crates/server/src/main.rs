use mestor_server::config::{Config, USAGE};
use mestor_server::db::{self, Database};
use std::{path::Path, process::ExitCode};
use tokio::net::TcpListener;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|arg| arg == "backup") {
        let [_, source, output] = args.as_slice() else {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        };
        return match db::backup(Path::new(source), Path::new(output)) {
            Ok(()) => {
                eprintln!("Account database snapshot saved");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Database snapshot failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let config = match Config::from_args(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Configuration error: {error}\n{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let Some(files) = &config.tls_files else {
        eprintln!("TLS service trust/certificate/key configuration is required\n{USAGE}");
        return std::process::ExitCode::FAILURE;
    };
    let endpoint =
        match mestor_service_channel::ServiceTrust::load(&files.trust).and_then(|trust| {
            mestor_service_channel::ServerEndpoint::from_files(
                trust,
                &files.certificate,
                &files.private_key,
            )
        }) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                eprintln!("{error}");
                return std::process::ExitCode::FAILURE;
            }
        };
    let database = match config
        .database
        .as_ref()
        .map(|file| Database::open(file.0.clone(), db::DEFAULT_QUEUE_CAPACITY))
        .transpose()
    {
        Ok(database) => database,
        Err(error) => {
            eprintln!("Account database initialization failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("Server runtime initialization failed");
            return std::process::ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let listener = TcpListener::bind(config.bind).await?;
        eprintln!("Mestor TLS shell listening on {}", listener.local_addr()?);
        mestor_server::serve_tls(listener, config, endpoint, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    });
    if let Some(database) = database
        && let Err(error) = database.close()
    {
        eprintln!("Account database shutdown failed: {error}");
        return ExitCode::FAILURE;
    }
    match result {
        Ok(report) => {
            eprintln!(
                "Server stopped: completed={}, rejected={}, protocol_errors={}, timeouts={}, task_failures={}, tls_errors={}, transport_errors={}",
                report.completed,
                report.rejected_at_capacity,
                report.protocol_errors,
                report.timeouts,
                report.task_failures,
                report.tls_errors,
                report.transport_errors
            );
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Server failed: {:?}", error.kind());
            std::process::ExitCode::FAILURE
        }
    }
}

use mestor_server::config::{Config, USAGE};
use tokio::net::TcpListener;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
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

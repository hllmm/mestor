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
        eprintln!("Mestor A1 shell listening on {}", listener.local_addr()?);
        mestor_server::serve(listener, config, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
    });
    match result {
        Ok(report) => {
            eprintln!(
                "Server stopped: completed={}, rejected={}, protocol_errors={}, timeouts={}, task_failures={}",
                report.completed,
                report.rejected_at_capacity,
                report.protocol_errors,
                report.timeouts,
                report.task_failures
            );
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Server failed: {:?}", error.kind());
            std::process::ExitCode::FAILURE
        }
    }
}

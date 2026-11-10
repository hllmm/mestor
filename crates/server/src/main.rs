use mestor_server::config::{Config, USAGE};
use mestor_server::db::{self, Database};
use std::{path::Path, process::ExitCode, sync::Arc};
use tokio::net::TcpListener;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(feature = "release-accounts")]
    if args != ["--help"] && rusqlite::version_number() < 3_054_000 {
        eprintln!(
            "Release account service requires SQLite 3.54.0 or newer. Linked version is {}.",
            rusqlite::version()
        );
        return ExitCode::FAILURE;
    }
    run(args)
}

#[cfg(all(
    unix,
    any(feature = "registration-qualification", feature = "release-accounts")
))]
mod account_setup;

fn run(args: Vec<String>) -> ExitCode {
    #[cfg(all(
        unix,
        any(feature = "registration-qualification", feature = "release-accounts")
    ))]
    let (args, account_setup) = match account_setup::parse(args) {
        Ok(value) => value,
        Err(exit) => return exit,
    };
    if args == ["--help"] {
        println!("{USAGE}");
        #[cfg(feature = "release-accounts")]
        println!(
            "mestor-server init-accounts <absolute-setup-path>\nmestor-server serve-accounts <absolute-setup-path> <TLS and database arguments>"
        );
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
    if args.first().is_some_and(|arg| arg == "grant-registration") {
        return grant_registration(&args);
    }
    #[cfg(all(unix, feature = "release-accounts"))]
    if account_setup.is_none() {
        eprintln!("Use serve-accounts with an explicit release setup path");
        return ExitCode::FAILURE;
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
    #[cfg(all(
        unix,
        any(feature = "registration-qualification", feature = "release-accounts")
    ))]
    if account_setup.as_ref().is_some_and(|setup| {
        config.database.is_none() || endpoint.trust().opaque_server_key() != &setup.public_key()
    }) {
        eprintln!("Account service requires a database and the matching trusted OPAQUE pin");
        return ExitCode::FAILURE;
    }
    let database = match config
        .database
        .as_ref()
        .map(|file| Database::open(file.0.clone(), db::DEFAULT_QUEUE_CAPACITY))
        .transpose()
    {
        Ok(database) => database.map(Arc::new),
        Err(error) => {
            eprintln!("Account database initialization failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(all(
        unix,
        any(feature = "registration-qualification", feature = "release-accounts")
    ))]
    let registration = account_setup
        .zip(database.as_ref())
        .map(|(setup, database)| {
            mestor_server::registration::RegistrationService::new(database.clone(), setup)
        });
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
    let captcha = database
        .as_ref()
        .map(|database| CaptchaService::new(database.clone()));
    let result = runtime.block_on(async {
        #[cfg(all(unix, feature = "release-accounts"))]
        {
            let database = database.as_ref().ok_or(std::io::ErrorKind::InvalidInput)?;
            account_setup::bind_database(database, endpoint.trust())
                .await
                .map_err(std::io::Error::other)?;
        }
        let listener = TcpListener::bind(config.bind).await?;
        eprintln!("Mestor TLS shell listening on {}", listener.local_addr()?);
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(all(
            unix,
            any(feature = "registration-qualification", feature = "release-accounts")
        ))]
        if let Some(registration) = registration {
            return mestor_server::serve_tls_with_registration(
                listener,
                config,
                endpoint,
                registration,
                shutdown,
            )
            .await;
        }
        match captcha {
            Some(captcha) => {
                mestor_server::serve_tls_with_captcha(listener, config, endpoint, captcha, shutdown)
                    .await
            }
            None => mestor_server::serve_tls(listener, config, endpoint, shutdown).await,
        }
    });
    if let Some(database) = database
        && let Err(error) = Arc::try_unwrap(database)
            .map_err(|_| db::DbError::Closed)
            .and_then(Database::close)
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
use mestor_protocol::account::FlowId;
use mestor_server::captcha::{CaptchaService, issue_operator_grant};

fn grant_registration(args: &[String]) -> ExitCode {
    let [_, path, operation, commitment] = args else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let result = (|| -> Result<(), db::DbError> {
        let operation = decode_hex(operation)
            .and_then(|bytes| FlowId::new(bytes).ok())
            .ok_or(db::DbError::AuthorizationRejected)?;
        let commitment = decode_hex(commitment).ok_or(db::DbError::AuthorizationRejected)?;
        if !Path::new(path).is_file() {
            return Err(db::DbError::InvalidPath);
        }
        let database = Database::open(path.into(), 1)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|_| db::DbError::Storage)?;
        let grant = runtime.block_on(issue_operator_grant(&database, operation, commitment));
        database.close()?;
        let token = grant?;
        use std::io::Write;
        let mut output = std::io::stdout().lock();
        for byte in token.as_bytes() {
            write!(output, "{byte:02x}").map_err(|_| db::DbError::Storage)?;
        }
        writeln!(output).map_err(|_| db::DbError::Storage)?;
        output.flush().map_err(|_| db::DbError::Storage)
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Registration grant failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut decoded = [0; N];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(decoded)
}

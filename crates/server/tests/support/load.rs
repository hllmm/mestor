use super::*;
use mestor_protocol::directory::{DirectoryAction, DirectoryResponse, DisplayName};
use serde_json::{Value, json};
use std::{collections::BTreeMap, future::Future, time::Instant};
use tokio::{sync::mpsc, task::JoinSet};

type Sample = (&'static str, Option<Duration>);

async fn timed<T>(
    samples: &mpsc::UnboundedSender<Sample>,
    operation: &'static str,
    work: impl Future<Output = T>,
) -> T {
    samples.send((operation, None)).unwrap();
    let start = Instant::now();
    let value = timeout(Duration::from_secs(60), work)
        .await
        .unwrap_or_else(|_| panic!("{operation} timed out"));
    samples.send((operation, Some(start.elapsed()))).unwrap();
    value
}

async fn user_flow(server: Arc<Running>, samples: mpsc::UnboundedSender<Sample>, user: u8) {
    let name = format!("load{user:03}");
    let enrolled = timed(&samples, "register", enroll_as(&server, user, &name)).await;
    let (_, seed) = enrolled.private_seeds();
    let session = timed(
        &samples,
        "login",
        login_as(&server, &name, seed, SessionScope::Device),
    )
    .await;
    timed(&samples, "directory_publish_and_lookup", async {
        let username = Username::new(&name).unwrap();
        let updated = directory::call(
            &server,
            &session,
            seed,
            DirectoryAction::Update {
                expected_revision: 1,
                display_name: DisplayName::new(&name).unwrap(),
                discoverable: true,
            },
        )
        .await;
        assert!(matches!(
            updated,
            ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Own { revision: 2, .. }
            ))
        ));
        let found = directory::call(
            &server,
            &session,
            seed,
            DirectoryAction::Lookup(username.clone()),
        )
        .await;
        assert!(matches!(
            found,
            ResponseMessage::Authentication(AuthenticationResponse::Directory(
                DirectoryResponse::Found(entry)
            )) if entry.username == username
        ));
    })
    .await;
    timed(
        &samples,
        "mailbox_install_submit_fetch_ack",
        mailbox::load_round_trip(&server, &session, seed, user),
    )
    .await;
}

fn operations(mut samples: mpsc::UnboundedReceiver<Sample>) -> Value {
    let mut counts = BTreeMap::<_, (usize, Vec<Duration>)>::new();
    while let Ok((operation, sample)) = samples.try_recv() {
        let (attempted, durations) = counts.entry(operation).or_default();
        match sample {
            None => *attempted += 1,
            Some(duration) => durations.push(duration),
        }
    }
    let report = counts
        .into_iter()
        .map(|(operation, (attempted, mut durations))| {
            durations.sort_unstable();
            let percentile = |p: usize| {
                let rank = (durations.len() * p).div_ceil(100);
                rank.checked_sub(1)
                    .map(|index| durations[index].as_secs_f64() * 1000.0)
            };
            let errors = attempted - durations.len();
            (
                operation,
                json!({
                    "attempted": attempted,
                    "succeeded": durations.len(),
                    "errors": errors,
                    "errorRate": errors as f64 / attempted as f64,
                    "p50Ms": percentile(50),
                    "p95Ms": percentile(95),
                    "p99Ms": percentile(99),
                }),
            )
        })
        .collect::<BTreeMap<_, _>>();
    json!(report)
}

fn setting(name: &str, default: u8) -> u8 {
    std::env::var(name).map_or(default, |value| value.parse().expect("expected an integer"))
}

#[tokio::test]
#[ignore = "opt-in synthetic TLS/SQLite workload"]
async fn local_tls_load() {
    let users = setting("MESTOR_QA_LOAD_USERS", 25);
    let concurrency = setting("MESTOR_QA_LOAD_CONCURRENCY", 8);
    assert!((1..=128).contains(&users) && (1..=users).contains(&concurrency));
    let config = Config::default();
    let max_connections = config.max_connections;
    let server = Arc::new(
        Running::start_with(
            QualificationSetup::generate().unwrap(),
            tempfile::tempdir().unwrap(),
            config,
        )
        .await,
    );
    let database_bytes = |suffix| {
        server
            .db_file(suffix)
            .metadata()
            .map_or(0, |entry| entry.len())
    };
    let initial_bytes = database_bytes("");
    let initial_wal_bytes = database_bytes("-wal");
    let (sender, receiver) = mpsc::unbounded_channel();
    let mut tasks = JoinSet::new();
    let mut failed = 0;
    let start = Instant::now();
    for user in 1..=users {
        tasks.spawn(user_flow(Arc::clone(&server), sender.clone(), user));
        if tasks.len() == usize::from(concurrency) {
            failed += usize::from(tasks.join_next().await.unwrap().is_err());
        }
    }
    while let Some(result) = tasks.join_next().await {
        failed += usize::from(result.is_err());
    }
    drop(sender);
    let elapsed = start.elapsed();
    let final_bytes = database_bytes("");
    let final_wal_bytes = database_bytes("-wal");
    let (_, server_report) = Arc::try_unwrap(server)
        .ok()
        .unwrap()
        .stop_with_report()
        .await;
    let report = json!({
        "transport": "loopback TLS",
        "users": users,
        "concurrency": concurrency,
        "usersFailed": failed,
        "elapsedSeconds": elapsed.as_secs_f64(),
        "databaseBytesBefore": initial_bytes,
        "databaseBytesAfter": final_bytes,
        "walBytesBefore": initial_wal_bytes,
        "walBytesAfter": final_wal_bytes,
        "operations": operations(receiver),
        "server": {
            "maxConnections": max_connections,
            "accepted": server_report.accepted,
            "rejectedAtCapacity": server_report.rejected_at_capacity,
            "peakTasks": server_report.peak_tasks,
            "protocolErrors": server_report.protocol_errors,
            "tlsErrors": server_report.tls_errors,
            "transportErrors": server_report.transport_errors,
            "timeouts": server_report.timeouts,
            "taskFailures": server_report.task_failures,
        },
    });
    println!("R4_LOAD {report}");
    assert!(failed < usize::from(users), "all synthetic users failed");
}

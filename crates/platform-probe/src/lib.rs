use slint::ComponentHandle;
use std::path::{Path, PathBuf};

#[cfg(all(feature = "network-qualification", not(debug_assertions)))]
compile_error!("network-qualification is debug-only");
#[cfg(feature = "network-qualification")]
mod network_qa;
#[cfg(feature = "network-qualification")]
struct NetworkSetup {
    parent: PathBuf,
    control: network_qa::lifecycle::Control,
    receiver: tokio::sync::watch::Receiver<network_qa::lifecycle::Activity>,
}

pub use arti_client as tor_candidate;
pub use libsignal_protocol as e2ee_candidate;
pub use opaque_ke as password_candidate;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ProbeRecord {
    pub revision: u32,
    pub payload: Vec<u8>,
}

pub fn storage_probe(path: &Path) -> Result<ProbeRecord, Box<dyn std::error::Error>> {
    let record = ProbeRecord {
        revision: 1,
        payload: b"mestor-platform-check".to_vec(),
    };
    let encoded = postcard::to_allocvec(&record)?;
    {
        let db = rusqlite::Connection::open(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS probe (id INTEGER PRIMARY KEY, value BLOB NOT NULL);",
        )?;
        db.execute(
            "INSERT INTO probe(id, value) VALUES (1, ?1) \
             ON CONFLICT(id) DO UPDATE SET value = excluded.value",
            rusqlite::params![encoded],
        )?;
    }
    let reopened = rusqlite::Connection::open(path)?;
    let stored: Vec<u8> =
        reopened.query_row("SELECT value FROM probe WHERE id = 1", [], |row| row.get(0))?;
    Ok(postcard::from_bytes(&stored)?)
}

slint::slint! {
    import { Button, VerticalBox } from "std-widgets.slint";
    export component ProbeWindow inherits Window {
        title: "Mestor platform validation";
        width: 400px;
        height: root.network-enabled ? 520px : 300px;
        in property <string> status: "Checking local persistence...";
        in-out property <string> input-status: "Press the button to check native input.";
        in property <bool> network-enabled: false;
        in property <string> network-status: "Preparing native network worker...";
        callback network-retry();
        callback network-pause();
        callback network-resume();
        VerticalBox {
            padding-top: 24px + root.safe-area-insets.top;
            padding-bottom: 24px + root.safe-area-insets.bottom;
            padding-left: 24px + root.safe-area-insets.left;
            padding-right: 24px + root.safe-area-insets.right;
            spacing: 16px;
            Text { text: "Mestor"; font-size: 28px; }
            Text { text: root.status; wrap: word-wrap; }
            Button {
                text: "Check input";
                clicked => { root.input-status = "Native input received."; }
            }
            Text { text: root.input-status; wrap: word-wrap; }
            if root.network-enabled: VerticalBox {
                spacing: 8px;
                Text { text: root.network-status; wrap: word-wrap; }
                Button { text: "Check onion"; clicked => { root.network-retry(); } }
                Button { text: "Pause checks"; clicked => { root.network-pause(); } }
                Button { text: "Resume checks"; clicked => { root.network-resume(); } }
            }
            Text { text: "Build probe only. No accounts or messages."; wrap: word-wrap; }
        }
    }
}

pub fn run_probe(storage_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "network-qualification")]
    {
        let parent = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| std::io::Error::other("Private application parent unavailable"))?;
        let (control, receiver) = network_qa::lifecycle::Control::new(true);
        run_probe_inner(
            storage_path,
            NetworkSetup {
                parent: parent.into(),
                control,
                receiver,
            },
        )
    }
    #[cfg(not(feature = "network-qualification"))]
    run_probe_inner(storage_path)
}

fn run_probe_inner(
    storage_path: PathBuf,
    #[cfg(feature = "network-qualification")] setup: NetworkSetup,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "network-qualification")]
    mestor_embedded_tor::initialize_crypto_provider()?;
    #[cfg(not(feature = "network-qualification"))]
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("Rustls provider already installed"))?;
    let window = ProbeWindow::new()?;
    #[cfg(all(feature = "network-qualification", windows))]
    let _power = network_qa::windows_power::Subscription::register(setup.control.clone())?;
    #[cfg(feature = "network-qualification")]
    let worker = {
        window.set_network_enabled(true);
        let retry = setup.control.clone();
        window.on_network_retry(move || retry.retry());
        let pause = setup.control.clone();
        window.on_network_pause(move || pause.pause());
        let resume = setup.control.clone();
        window.on_network_resume(move || resume.resume());
        let close = setup.control.clone();
        window.window().on_close_requested(move || {
            close.stop();
            slint::CloseRequestResponse::HideWindow
        });
        let weak = window.as_weak();
        let view_control = setup.control.clone();
        network_qa::Worker::start(
            setup.parent,
            setup.control,
            setup.receiver,
            move |snapshot| {
                let control = view_control.clone();
                let _ = weak.upgrade_in_event_loop(move |window| {
                    if control.is_current(snapshot.activity) {
                        window.set_network_status(snapshot.text().into());
                    }
                });
            },
        )
        .map_err(std::io::Error::other)?
    };
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let status = match storage_probe(&storage_path) {
            Ok(_) => "SQLite/Postcard reopen check passed.".to_owned(),
            Err(error) => format!("Persistence check failed: {error}"),
        };
        let _ = weak.upgrade_in_event_loop(move |window| window.set_status(status.into()));
    });
    let result = window.run();
    #[cfg(feature = "network-qualification")]
    worker.finish().map_err(std::io::Error::other)?;
    result?;
    Ok(())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let Some(data_path) = app.internal_data_path() else {
        eprintln!("Mestor probe: private application data path unavailable");
        return;
    };
    #[cfg(feature = "network-qualification")]
    let (control, receiver) = network_qa::lifecycle::Control::new(false);
    #[cfg(feature = "network-qualification")]
    let initialization = {
        let events = control.clone();
        slint::android::init_with_event_listener(app, move |event| {
            use slint::android::android_activity::{MainEvent, PollEvent};
            match event {
                PollEvent::Main(MainEvent::Resume { .. }) => events.resume(),
                // Surface recreation can happen while the Activity stays resumed;
                // it must not leave networking paused without a later Resume.
                PollEvent::Main(MainEvent::Pause | MainEvent::Stop) => events.pause(),
                PollEvent::Main(MainEvent::Destroy) => events.stop(),
                _ => {}
            }
        })
    };
    #[cfg(not(feature = "network-qualification"))]
    let initialization = slint::android::init(app);
    if let Err(error) = initialization {
        eprintln!("Mestor probe: Android UI initialization failed: {error}");
        return;
    }
    #[cfg(feature = "network-qualification")]
    let result = run_probe_inner(
        data_path.join("probe.sqlite"),
        NetworkSetup {
            parent: data_path,
            control,
            receiver,
        },
    );
    #[cfg(not(feature = "network-qualification"))]
    let result = run_probe(data_path.join("probe.sqlite"));
    if let Err(error) = result {
        eprintln!("Mestor probe failed: {error}");
    }
}

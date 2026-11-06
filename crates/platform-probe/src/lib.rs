use slint::ComponentHandle;
use std::path::{Path, PathBuf};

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
        height: 300px;
        in property <string> status: "Checking local persistence...";
        in-out property <string> input-status: "Press the button to check native input.";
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
            Text { text: "Build probe only. No accounts or messages."; wrap: word-wrap; }
        }
    }
}

pub fn run_probe(storage_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("Rustls provider already installed"))?;
    let window = ProbeWindow::new()?;
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let status = match storage_probe(&storage_path) {
            Ok(_) => "SQLite/Postcard reopen check passed.".to_owned(),
            Err(error) => format!("Persistence check failed: {error}"),
        };
        let _ = weak.upgrade_in_event_loop(move |window| window.set_status(status.into()));
    });
    window.run()?;
    Ok(())
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let Some(data_path) = app.internal_data_path() else {
        eprintln!("Mestor probe: private application data path unavailable");
        return;
    };
    if let Err(error) = slint::android::init(app) {
        eprintln!("Mestor probe: Android UI initialization failed: {error}");
        return;
    }
    if let Err(error) = run_probe(data_path.join("probe.sqlite")) {
        eprintln!("Mestor probe failed: {error}");
    }
}

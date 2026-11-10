use slint::ComponentHandle;
use std::path::{Path, PathBuf};

#[cfg(all(
    any(feature = "account-qualification", feature = "release-accounts"),
    any(windows, target_os = "android")
))]
mod account_qa;

#[cfg(all(
    any(feature = "account-qualification", feature = "release-accounts"),
    windows
))]
pub use account_qa::run_windows as run_accounts;

#[cfg(all(
    feature = "release-accounts",
    any(debug_assertions, not(any(windows, target_os = "android")))
))]
compile_error!("release accounts require a Windows or Android release build");
#[cfg(all(
    feature = "release-accounts",
    any(
        feature = "network-qualification",
        feature = "device-storage-qualification"
    )
))]
compile_error!("release accounts and qualification features are mutually exclusive");

#[cfg(all(feature = "device-storage-qualification", not(debug_assertions)))]
compile_error!("device-storage qualification requires a debug build");
#[cfg(all(
    feature = "device-storage-qualification",
    any(windows, target_os = "android")
))]
mod vault_lifecycle;
#[cfg(all(
    feature = "device-storage-qualification",
    any(windows, target_os = "android")
))]
struct VaultSetup {
    control: vault_lifecycle::Control,
    directory: PathBuf,
    #[cfg(windows)]
    protector: mestor_authentication::device_storage::DpapiProtector,
    #[cfg(target_os = "android")]
    protector: mestor_authentication::device_storage::AndroidProtector,
}

#[cfg(all(feature = "network-qualification", not(debug_assertions)))]
compile_error!("network-qualification is debug-only");
#[cfg(any(feature = "network-qualification", feature = "release-accounts"))]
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
    import { RotationChallenge } from "../ui/rotation-challenge.slint";
    export component ProbeWindow inherits Window {
        title: "Mestor platform validation";
        icon: @image-url("../ui/mestor-logo.svg");
        width: 400px;
        height: (root.network-enabled ? 520px : 300px) + (root.vault-enabled ? 100px : 0px);
        in property <string> status: "Checking local persistence...";
        in-out property <string> input-status: "Press the button to check native input.";
        in property <bool> network-enabled: false;
        in property <string> network-status: "Preparing native network worker...";
        callback network-retry();
        callback network-pause();
        callback network-resume();
        in-out property <bool> captcha-open: false;
        in-out property <bool> captcha-ready: false;
        in property <image> captcha-reference;
        in property <image> captcha-scrambled;
        in-out property <int> captcha-turn: 0;
        in property <string> captcha-status;
        in property <bool> vault-enabled: false;
        in property <bool> vault-available: false;
        in property <bool> vault-unlocked: false;
        in property <string> vault-status: "Test vault locked.";
        callback vault-toggle();
        callback captcha-start();
        callback captcha-solve(int);
        if !root.captcha-open: VerticalBox {
            padding-top: 24px + root.safe-area-insets.top;
            padding-bottom: 24px + root.safe-area-insets.bottom;
            padding-left: 24px + root.safe-area-insets.left;
            padding-right: 24px + root.safe-area-insets.right;
            spacing: 16px;
            HorizontalLayout {
                spacing: 10px;
                Image {
                    source: @image-url("../ui/mestor-logo.svg");
                    width: 38px;
                    height: 38px;
                    accessible-role: none;
                }
                Text { text: "Mestor"; font-size: 28px; vertical-alignment: center; }
            }
            Text { text: root.status; wrap: word-wrap; }
            Button {
                text: "Check input";
                clicked => { root.input-status = "Native input received."; }
            }
            Text { text: root.input-status; wrap: word-wrap; }
            if root.vault-enabled: VerticalBox {
                spacing: 6px;
                Text { text: root.vault-status; wrap: word-wrap; }
                Button {
                    text: root.vault-unlocked ? "Lock test vault" : "Unlock test vault";
                    enabled: root.vault-available;
                    clicked => { root.vault-toggle(); }
                }
            }
            if root.network-enabled: VerticalBox {
                spacing: 8px;
                Text { text: root.network-status; wrap: word-wrap; }
                Button { text: "Check onion"; clicked => { root.network-retry(); } }
                Button { text: "Pause checks"; clicked => { root.network-pause(); } }
                Button { text: "Resume checks"; clicked => { root.network-resume(); } }
                Button {
                    text: "Rotation challenge";
                    clicked => { root.captcha-open = true; root.captcha-start(); }
                }
            }
            Text { text: "Build probe only. No accounts or messages."; wrap: word-wrap; }
        }
        if root.captcha-open: VerticalBox {
            padding-top: 16px + root.safe-area-insets.top;
            padding-bottom: 16px + root.safe-area-insets.bottom;
            padding-left: 16px + root.safe-area-insets.left;
            padding-right: 16px + root.safe-area-insets.right;
            spacing: 8px;
            Text { text: "Align the rotation"; font-size: 24px; }
            Text { text: "Match the two images with the arrow keys or turn buttons."; wrap: word-wrap; }
            RotationChallenge {
                ready: root.captcha-ready;
                reference: root.captcha-reference;
                scrambled: root.captcha-scrambled;
                turn <=> root.captcha-turn;
                submit(turn) => { root.captcha-ready = false; root.captcha-solve(turn); }
            }
            Text { text: root.captcha-status; wrap: word-wrap; }
            Button {
                text: "New challenge";
                clicked => { root.captcha-start(); }
            }
            Button {
                text: "Back to probe";
                clicked => { root.captcha-open = false; root.network-retry(); }
            }
            Text { text: "For a nonvisual registration check, ask the operator for approval."; wrap: word-wrap; }
        }
    }
}

pub fn run_probe(storage_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(all(
        feature = "device-storage-qualification",
        any(windows, target_os = "android")
    ))]
    let vault = {
        #[cfg(windows)]
        {
            let directory = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .ok_or_else(|| std::io::Error::other("Private application parent unavailable"))?
                .join("MestorProbe")
                .join("device-vault-qualification");
            Some(VaultSetup {
                control: vault_lifecycle::Control::default(),
                directory,
                protector: mestor_authentication::device_storage::DpapiProtector,
            })
        }
        #[cfg(target_os = "android")]
        None
    };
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
            #[cfg(all(
                feature = "device-storage-qualification",
                any(windows, target_os = "android")
            ))]
            vault,
        )
    }
    #[cfg(not(feature = "network-qualification"))]
    run_probe_inner(
        storage_path,
        #[cfg(all(
            feature = "device-storage-qualification",
            any(windows, target_os = "android")
        ))]
        vault,
    )
}

fn run_probe_inner(
    storage_path: PathBuf,
    #[cfg(feature = "network-qualification")] setup: NetworkSetup,
    #[cfg(all(
        feature = "device-storage-qualification",
        any(windows, target_os = "android")
    ))]
    vault: Option<VaultSetup>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "network-qualification")]
    mestor_embedded_tor::initialize_crypto_provider()?;
    #[cfg(not(feature = "network-qualification"))]
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("Rustls provider already installed"))?;
    let window = ProbeWindow::new()?;
    #[cfg(all(
        feature = "device-storage-qualification",
        any(windows, target_os = "android")
    ))]
    let vault_control = vault.map(|vault| {
        vault
            .control
            .attach(&window, vault.directory, vault.protector);
        #[cfg(windows)]
        {
            use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
            let control = vault.control.clone();
            window.window().on_winit_window_event(move |_, event| {
                if let WindowEvent::Focused(active) = event {
                    control.foreground(*active);
                }
                EventResult::Propagate
            });
        }
        vault.control
    });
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
        let start = setup.control.clone();
        let start_view = window.as_weak();
        window.on_captcha_start(move || {
            let active = start.current().active();
            if let Some(window) = start_view.upgrade() {
                window.set_captcha_ready(false);
                window.set_captcha_status(
                    if active {
                        "Requesting challenge…"
                    } else {
                        "Checks are paused."
                    }
                    .into(),
                );
            }
            if active {
                start.check(network_qa::lifecycle::Check::Challenge);
            }
        });
        let solve = setup.control.clone();
        window.on_captcha_solve(move |turn| {
            if let Ok(turn) = u8::try_from(turn)
                && let Ok(turn) = mestor_protocol::captcha::Turn::new(turn)
            {
                solve.check(network_qa::lifecycle::Check::Solve(turn));
            }
        });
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
                        if window.get_captcha_open() {
                            show_captcha_snapshot(&window, snapshot);
                        }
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
    #[cfg(all(
        feature = "device-storage-qualification",
        any(windows, target_os = "android")
    ))]
    if let Some(control) = vault_control {
        control.foreground(false);
    }
    #[cfg(feature = "network-qualification")]
    worker.finish().map_err(std::io::Error::other)?;
    result?;
    Ok(())
}

#[cfg(feature = "network-qualification")]
fn show_captcha_snapshot(window: &ProbeWindow, snapshot: network_qa::Snapshot) {
    let status = match snapshot.state {
        "captcha-challenge" => "The challenge is ready.",
        "captcha-rejected" => "Alignment rejected. Try again or request a new challenge.",
        "captcha-granted" => "Alignment accepted. Registration check passed.",
        "connecting" => "Waiting for the onion service…",
        "paused" | "stopped" => "Checks are paused.",
        _ => "Request a new challenge to continue.",
    };
    window.set_captcha_status(status.into());
    window.set_captcha_ready(matches!(
        snapshot.state,
        "captcha-challenge" | "captcha-rejected"
    ));
    if let Some(images) = snapshot.images {
        window.set_captcha_turn(0);
        window.set_captcha_reference(captcha_image(&images.reference));
        window.set_captcha_scrambled(captcha_image(&images.scrambled));
    }
}

#[cfg(any(feature = "network-qualification", feature = "release-accounts"))]
fn captcha_image(pixels: &[u8; mestor_protocol::captcha::IMAGE_BYTES]) -> slint::Image {
    let side = mestor_protocol::captcha::IMAGE_SIDE as u32;
    let mut rgb = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(side, side);
    for (pixel, gray) in rgb.make_mut_slice().iter_mut().zip(pixels) {
        *pixel = slint::Rgb8Pixel {
            r: *gray,
            g: *gray,
            b: *gray,
        };
    }
    slint::Image::from_rgb8(rgb)
}

#[cfg(all(
    target_os = "android",
    any(feature = "device-storage-qualification", feature = "release-accounts")
))]
mod device_storage_qa;

#[cfg(all(
    target_os = "android",
    not(any(feature = "account-qualification", feature = "release-accounts"))
))]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    let Some(data_path) = app.internal_data_path() else {
        eprintln!("Mestor probe: private application data path unavailable");
        return;
    };
    #[cfg(feature = "network-qualification")]
    let (control, receiver) = network_qa::lifecycle::Control::new(false);
    #[cfg(feature = "device-storage-qualification")]
    let vault = device_storage_qa::activity_protector(&app)
        .ok()
        .map(|protector| VaultSetup {
            control: vault_lifecycle::Control::default(),
            directory: data_path.join("device-vault-ui-qualification"),
            protector,
        });
    #[cfg(any(
        feature = "network-qualification",
        feature = "device-storage-qualification"
    ))]
    let initialization = {
        #[cfg(feature = "network-qualification")]
        let events = control.clone();
        #[cfg(feature = "device-storage-qualification")]
        let vault_events = vault.as_ref().map(|vault| vault.control.clone());
        slint::android::init_with_event_listener(app, move |event| {
            use slint::android::android_activity::{MainEvent, PollEvent};
            #[cfg(feature = "device-storage-qualification")]
            if let Some(control) = &vault_events {
                match event {
                    PollEvent::Main(MainEvent::Resume { .. }) => control.foreground(true),
                    PollEvent::Main(MainEvent::Pause | MainEvent::Stop | MainEvent::Destroy) => {
                        control.foreground(false)
                    }
                    _ => {}
                }
            }
            #[cfg(feature = "network-qualification")]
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
    #[cfg(not(any(
        feature = "network-qualification",
        feature = "device-storage-qualification"
    )))]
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
        #[cfg(feature = "device-storage-qualification")]
        vault,
    );
    #[cfg(not(feature = "network-qualification"))]
    let result = run_probe_inner(
        data_path.join("probe.sqlite"),
        #[cfg(feature = "device-storage-qualification")]
        vault,
    );
    if let Err(error) = result {
        eprintln!("Mestor probe failed: {error}");
    }
}

#[cfg(all(
    target_os = "android",
    any(feature = "account-qualification", feature = "release-accounts")
))]
#[unsafe(no_mangle)]
fn android_main(app: slint::android::AndroidApp) {
    if account_qa::run_android(app).is_err() {
        eprintln!("Mestor account client could not start");
    }
}

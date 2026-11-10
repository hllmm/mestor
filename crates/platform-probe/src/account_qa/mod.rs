#[cfg(target_os = "android")]
mod accessibility;
mod client;
mod exchange;
#[cfg(target_os = "android")]
mod notifications;

use crate::network_qa::lifecycle::{Activity, Control, attempt};
use client::{AccountClient, ChatCommand, ChatView, Command, Profile, View, delivery_label, hex};
use exchange::Failure;
use mestor_authentication::device_storage::DeviceProtector;
use slint::ComponentHandle;
use std::{io, path::PathBuf, time::Duration};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

slint::slint! {
    import { AccountWindow, Action, ChatMessage, ChatPeer, Page } from "../../ui/accounts.slint";
    export { AccountWindow, Action, ChatMessage, ChatPeer, Page }
}

type AppResult = Result<(), Box<dyn std::error::Error>>;

#[cfg(windows)]
pub fn run_windows() -> AppResult {
    let parent = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("Private application parent unavailable"))?;
    let (control, receiver) = Control::new(true);
    let _power = crate::network_qa::windows_power::Subscription::register(control.clone())?;
    run(
        parent,
        mestor_authentication::device_storage::DpapiProtector,
        control,
        receiver,
    )
}

#[cfg(target_os = "android")]
pub fn run_android(app: slint::android::AndroidApp) -> AppResult {
    let parent = app
        .internal_data_path()
        .ok_or_else(|| io::Error::other("Private application parent unavailable"))?;
    let protector = crate::device_storage_qa::activity_protector(&app)
        .map_err(|_| io::Error::other("Keystore unavailable"))?;
    let (control, receiver) = Control::new(false);
    let events = control.clone();
    slint::android::init_with_event_listener(app.clone(), move |event| {
        use slint::android::android_activity::{MainEvent, PollEvent};
        match event {
            PollEvent::Main(MainEvent::Resume { .. }) => events.resume(),
            PollEvent::Main(MainEvent::Pause | MainEvent::Stop) => events.pause(),
            PollEvent::Main(MainEvent::Destroy) => events.stop(),
            _ => {}
        }
    })?;
    run(parent, protector, control, receiver, app)
}

fn run(
    parent: PathBuf,
    protector: impl DeviceProtector + Send + 'static,
    control: Control,
    mut lifecycle: watch::Receiver<Activity>,
    #[cfg(target_os = "android")] app: slint::android::AndroidApp,
) -> AppResult {
    let window = AccountWindow::new()?;
    window.set_release_account_ui(cfg!(feature = "release-accounts"));
    #[cfg(target_os = "android")]
    let _accessibility = accessibility::attach(&app, &window, control.clone())?;
    #[cfg(target_os = "android")]
    let notifications = notifications::Bridge::attach(&app)
        .ok()
        .map(std::sync::Arc::new);
    #[cfg(target_os = "android")]
    window.set_notifications_available(notifications.is_some());
    let (sender, mut commands) = mpsc::channel::<Command>(1);
    #[cfg(windows)]
    {
        use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
        let events = control.clone();
        let view = window.as_weak();
        window.window().on_winit_window_event(move |_, event| {
            // Keep forms intact when users consult an operator or password
            // manager. Lock an open account or a pending replacement.
            if matches!(event, WindowEvent::Focused(false))
                && view.upgrade().is_some_and(|window| {
                    matches!(
                        window.get_page(),
                        Page::Settings
                            | Page::Search
                            | Page::Delete
                            | Page::Replace
                            | Page::Chat
                            | Page::Handoff
                    )
                })
            {
                events.retry();
            }
            EventResult::Propagate
        });
    }
    let actions = window.as_weak();
    let action_control = control.clone();
    #[cfg(target_os = "android")]
    let notification_settings = notifications.clone();
    window.on_action(move |action| {
        let Some(window) = actions.upgrade() else {
            return;
        };
        if window.get_busy() || !action_control.current().active() {
            return;
        }
        if action == Action::Notifications {
            #[cfg(target_os = "android")]
            if let Some(bridge) = &notification_settings
                && !bridge.settings()
            {
                window.set_notice("Notification settings could not be opened.".into());
            }
            return;
        }
        if action == Action::Search {
            window.set_found("".into());
        }
        let command = command(&window, action);
        if sender.try_send(command).is_ok() {
            window.set_busy(true);
            window.set_notice("".into());
            if action == Action::Retry {
                window.set_network("Connecting through Tor…".into());
            }
        }
    });
    let close = control.clone();
    window.window().on_close_requested(move || {
        close.stop();
        slint::CloseRequestResponse::HideWindow
    });
    let weak = window.as_weak();
    let events = control.clone();
    let worker = std::thread::Builder::new()
        .name("mestor-account-worker".into())
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                post(&weak, &events, events.current(), |window| {
                    failure(window, Failure::Local)
                });
                return;
            };
            runtime.block_on(async {
                let setup =
                    mestor_embedded_tor::initialize_crypto_provider().map_err(|_| Failure::Trust);
                let setup = match setup {
                    Ok(()) => AccountClient::new(&parent, protector).await,
                    Err(error) => Err(error),
                };
                let mut client = match setup {
                    Ok(client) => client,
                    Err(error) => {
                        post(&weak, &events, events.current(), move |window| {
                            failure(window, error);
                            window.set_network("Account setup failed".into());
                        });
                        return;
                    }
                };
                'lifecycle: loop {
                    let activity = *lifecycle.borrow_and_update();
                    if activity.stopped {
                        break;
                    }
                    client.lock();
                    client.tor.set_background(!activity.active());
                    while commands.try_recv().is_ok() {}
                    post(&weak, &events, activity, move |window| {
                        clear_session(window);
                        window.set_ready(false);
                        window.set_busy(activity.active());
                        window.set_network(
                            if activity.active() {
                                "Connecting through Tor…"
                            } else {
                                "Tor paused. Account locked."
                            }
                            .into(),
                        );
                    });
                    if !activity.active() {
                        if lifecycle.changed().await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let mut command = Command::Retry;
                    let mut retry = Reconnect::default();
                    loop {
                        let check_connection = matches!(command, Command::Retry);
                        let clear_draft = matches!(command, Command::Chat(ChatCommand::Send(_)));
                        let Some(result) = attempt(&mut lifecycle, client.execute(command)).await
                        else {
                            continue 'lifecycle;
                        };
                        if cfg!(target_os = "android") {
                            retry.update(check_connection, &result);
                        }
                        #[cfg(target_os = "android")]
                        if events.is_current(activity) && let Some(bridge) = &notifications {
                            client.deliver_notification(|| bridge.post());
                        }
                        post(&weak, &events, activity, move |window| {
                            window.set_busy(false);
                            match result {
                                Ok(view) => {
                                    if clear_draft { window.set_chat_text("".into()); }
                                    render(window, view);
                                }
                                Err(error) => failure(window, error),
                            }
                        });
                        loop {
                            let delay = client.chat_delay();
                            tokio::select! { biased;
                                _ = lifecycle.changed() => continue 'lifecycle,
                                received = commands.recv() => {
                                    let Some(received) = received else { break 'lifecycle };
                                    command = received;
                                    break;
                                }
                                _ = retry.wait(), if retry.deadline.is_some() => {
                                    command = Command::Retry;
                                    break;
                                }
                                _ = tokio::time::sleep(delay.unwrap_or_default()), if delay.is_some() => {}
                            }
                            tokio::select! { biased;
                                _ = lifecycle.changed() => continue 'lifecycle,
                                received = commands.recv() => {
                                    let Some(received) = received else { break 'lifecycle };
                                    command = received;
                                    break;
                                }
                                result = client.chat_tick() => {
                                    #[cfg(target_os = "android")]
                                    if events.is_current(activity) && let Some(bridge) = &notifications {
                                        client.deliver_notification(|| bridge.post());
                                    }
                                    if let Some(view) = result {
                                        post(&weak, &events, activity, move |window| {
                                            if window.get_page() == Page::Chat {
                                                render_chat(window, view);
                                            } else if let ChatView::Ready(snapshot) = view {
                                                window.set_account_mailbox_status(snapshot.network.into());
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                client.lock();
                client.tor.set_background(true);
            });
            runtime.shutdown_timeout(Duration::from_secs(1));
        })?;
    let result = window.run();
    control.stop();
    if worker.join().is_err() {
        return Err(io::Error::other("Account worker stopped unexpectedly").into());
    }
    result?;
    Ok(())
}

#[derive(Default)]
struct Reconnect {
    failures: u32,
    deadline: Option<tokio::time::Instant>,
}

impl Reconnect {
    fn update(&mut self, check_connection: bool, result: &Result<View, Failure>) {
        use mestor_protocol::error::ErrorCode;
        match (check_connection, result) {
            (_, Err(Failure::Offline))
            | (true, Err(Failure::Server(ErrorCode::Busy | ErrorCode::Timeout))) => {
                self.failures = (self.failures + 1).min(6);
                self.deadline = Some(
                    tokio::time::Instant::now() + Duration::from_secs(1 << (self.failures - 1)),
                );
            }
            (true, _) | (_, Err(Failure::Trust)) => *self = Self::default(),
            (false, _) => {}
        }
    }

    async fn wait(&self) {
        if let Some(deadline) = self.deadline {
            tokio::time::sleep_until(deadline).await;
        }
    }
}

fn post(
    view: &slint::Weak<AccountWindow>,
    control: &Control,
    activity: Activity,
    update: impl FnOnce(&AccountWindow) + Send + 'static,
) {
    let control = control.clone();
    let _ = view.upgrade_in_event_loop(move |window| {
        if control.is_current(activity) {
            update(&window);
        }
    });
}

fn command(window: &AccountWindow, action: Action) -> Command {
    let password = || {
        let password = Zeroizing::new(window.get_password().to_string());
        window.set_password("".into());
        password
    };
    match action {
        Action::Retry => Command::Retry,
        Action::Notifications => unreachable!("notification settings run on the UI thread"),
        Action::Login => Command::Login(window.get_username().to_string(), password()),
        Action::Visual => Command::NewRegistration(true),
        Action::Operator => Command::NewRegistration(false),
        Action::Solve => Command::Solve(window.get_turn()),
        Action::Register => {
            let grant = Zeroizing::new(window.get_grant().to_string());
            window.set_grant("".into());
            Command::Register(window.get_username().to_string(), password(), grant)
        }
        Action::Replace => Command::Replace,
        Action::HandoffOpen => Command::HandoffOpen,
        Action::HandoffDiscard => Command::HandoffDiscard,
        Action::HandoffExport => Command::HandoffExport(
            window.get_handoff_code().to_string(),
            window.get_handoff_path().to_string(),
        ),
        Action::HandoffCancel => Command::HandoffCancel,
        Action::HandoffImport => Command::HandoffImport(window.get_handoff_path().to_string()),
        Action::Cancel => Command::Cancel,
        Action::Logout => Command::Logout,
        Action::Search => Command::Search(window.get_query().to_string()),
        Action::Refresh => Command::Refresh,
        Action::Update => Command::Update(
            window.get_display_name().to_string(),
            window.get_discoverable(),
        ),
        Action::Rename => Command::Rename(window.get_new_username().to_string()),
        Action::Mailbox => {
            Command::Mailbox(window.get_host().to_string(), window.get_port().to_string())
        }
        Action::ReadMailbox => Command::ReadMailbox,
        Action::Password => {
            let next = Zeroizing::new(window.get_next_password().to_string());
            window.set_next_password("".into());
            Command::ChangePassword(password(), next)
        }
        Action::PrepareRecovery => Command::PrepareRecovery(password()),
        Action::ActivateRecovery => Command::ActivateRecovery,
        Action::CloseRecoverySetup => Command::CloseRecoverySetup,
        Action::ResetPassword => {
            let code = Zeroizing::new(window.get_recovery_code().to_string());
            window.set_recovery_code("".into());
            window.set_next_password("".into());
            Command::ResetPassword(window.get_recovery_account().to_string(), code, password())
        }
        Action::BackToLogin => Command::BackToLogin,
        Action::Delete => Command::Delete,
        Action::ChatOpen => Command::Chat(ChatCommand::Open),
        Action::ChatFromSearch => Command::Chat(ChatCommand::OpenFound),
        Action::ChatRetry => Command::Chat(ChatCommand::Retry),
        Action::ChatEnable => Command::Chat(ChatCommand::Enable(password())),
        Action::ChatClose => Command::Chat(ChatCommand::Close),
        Action::ChatSelect => {
            Command::Chat(ChatCommand::Select(window.get_chat_peer().to_string()))
        }
        Action::ChatEarlier => Command::Chat(ChatCommand::Earlier),
        Action::ChatLatest => Command::Chat(ChatCommand::Latest),
        Action::ChatSend => Command::Chat(ChatCommand::Send(Zeroizing::new(
            window.get_chat_text().to_string(),
        ))),
        Action::ChatResend => {
            Command::Chat(ChatCommand::Resend(window.get_chat_message().to_string()))
        }
        Action::ChatRequestRecoveryStatus => Command::Chat(ChatCommand::RequestRecoveryStatus),
        Action::ChatRecoveryPreference => Command::Chat(ChatCommand::RecoveryPreference(
            window.get_chat_recovery_enabled(),
        )),
        Action::ChatErase => Command::Chat(ChatCommand::Erase(
            window.get_chat_message().to_string(),
            window.get_chat_message_outgoing(),
        )),
        Action::ChatRead => {
            Command::Chat(ChatCommand::MarkRead(window.get_chat_message().to_string()))
        }
        Action::ChatReadPreference => {
            Command::Chat(ChatCommand::ReadReceipts(window.get_chat_read_receipts()))
        }
        Action::ChatVerify => {
            Command::Chat(ChatCommand::Verify(window.get_chat_check().to_string()))
        }
        Action::ChatBlock => Command::Chat(ChatCommand::Block),
        Action::ChatRemove => Command::Chat(ChatCommand::Remove),
        Action::ChatCheckDevice => Command::Chat(ChatCommand::CheckDevice),
        Action::ChatMakeLink => Command::Chat(ChatCommand::MakeLink(password())),
        Action::ChatImportLink => {
            let link = Zeroizing::new(window.get_chat_link_input().to_string());
            window.set_chat_link_input("".into());
            Command::Chat(ChatCommand::ImportLink(link))
        }
        Action::ChatRequest => Command::Chat(ChatCommand::Request),
        Action::ChatAccept => Command::Chat(ChatCommand::Decide(true)),
        Action::ChatReject => Command::Chat(ChatCommand::Decide(false)),
    }
}

fn failure(window: &AccountWindow, error: Failure) {
    window.set_busy(false);
    match &error {
        Failure::Offline => {
            window.set_ready(false);
            window.set_network("Tor is offline".into());
        }
        Failure::Trust => {
            window.set_ready(false);
            window.set_network("Service verification failed".into());
        }
        _ => {}
    }
    window.set_notice(error.text().into());
}

fn clear_session(window: &AccountWindow) {
    clear_chat(window);
    window.set_password("".into());
    window.set_next_password("".into());
    window.set_recovery_account("".into());
    window.set_recovery_code("".into());
    window.set_recovery_display("".into());
    window.set_grant("".into());
    window.set_registration_code("".into());
    window.set_puzzle_ready(false);
    window.set_puzzle_solved(false);
    window.set_identity("".into());
    window.set_signed_name("".into());
    window.set_account_mailbox_status("".into());
    window.set_display_name("".into());
    window.set_discoverable(false);
    window.set_host("".into());
    window.set_port("".into());
    window.set_new_username("".into());
    window.set_query("".into());
    window.set_found("".into());
    window.set_handoff_offer("".into());
    window.set_handoff_code("".into());
    window.set_handoff_path("".into());
    window.set_handoff_frozen(false);
    window.set_handoff_staged(false);
    window.set_notice("".into());
    window.set_page(Page::Welcome);
}

fn profile(window: &AccountWindow, profile: Profile) {
    window.set_signed_name(profile.entry.username.as_str().into());
    window.set_identity(hex(profile.entry.account.as_bytes()).into());
    window.set_display_name(profile.entry.display_name.as_str().into());
    window.set_discoverable(profile.discoverable);
}

fn render(window: &AccountWindow, view: View) {
    match view {
        View::Chat(view) => render_chat(window, view),
        View::Online => {
            window.set_ready(true);
            window.set_notice("".into());
            window.set_network("Tor connected · service verified".into());
        }
        View::Registration(code, images) => {
            window.set_puzzle_ready(images.is_some());
            window.set_puzzle_solved(false);
            window.set_grant("".into());
            if let Some(images) = images {
                window.set_registration_code("".into());
                window.set_reference(crate::captcha_image(&images.reference));
                window.set_scrambled(crate::captcha_image(&images.scrambled));
                window.set_turn(0);
            } else {
                window.set_registration_code(code.into());
            }
        }
        View::PuzzleSolved => {
            window.set_puzzle_ready(false);
            window.set_puzzle_solved(true);
        }
        View::Replace { offer, staged } => {
            window.set_handoff_offer(offer.into());
            window.set_handoff_staged(staged);
            window.set_page(Page::Replace);
        }
        View::Handoff { frozen, notice } => {
            clear_chat(window);
            window.set_handoff_frozen(frozen);
            window.set_handoff_code("".into());
            if !notice.is_empty() {
                window.set_handoff_path("".into());
                window.set_notice(notice.into());
            }
            window.set_page(Page::Handoff);
        }
        View::Welcome => clear_session(window),
        View::SignedOut(notice) => {
            clear_session(window);
            window.set_notice(notice.into());
            window.set_page(Page::Login);
        }
        View::SignedIn(data) => {
            profile(window, data);
            window.set_page(Page::Settings);
        }
        View::Profile(data) => {
            profile(window, data);
            window.set_notice("Profile is up to date.".into());
        }
        View::Found(entry) => window.set_found(
            format!(
                "{} · @{}",
                entry.display_name.as_str(),
                entry.username.as_str()
            )
            .into(),
        ),
        View::Mailbox(host, port) => {
            window.set_host(host.into());
            window.set_port(port.into());
            window.set_notice("Mailbox preference is up to date.".into());
        }
        View::RecoveryPrepared(code) => {
            window.set_recovery_display(code.as_str().into());
        }
        View::RecoverySetupClosed(notice) => {
            window.set_password("".into());
            window.set_recovery_display("".into());
            window.set_notice(notice.into());
            window.set_page(Page::Settings);
        }
    }
}

fn clear_chat(window: &AccountWindow) {
    window.set_chat_setup(false);
    window.set_chat_peers(Default::default());
    window.set_chat_history(Default::default());
    window.set_chat_text("".into());
    window.set_chat_peer("".into());
    window.set_chat_check("".into());
    window.set_chat_message("".into());
    window.set_chat_fingerprint("".into());
    window.set_chat_title("".into());
    window.set_chat_network("".into());
    window.set_chat_link_input("".into());
    window.set_chat_share("".into());
    window.set_chat_incoming(false);
    window.set_chat_reconnect_required(false);
    window.set_chat_introduced(false);
    window.set_chat_selected(false);
    window.set_chat_writable(false);
    window.set_chat_verified(false);
    window.set_chat_read_receipts(false);
    window.set_chat_recovery_enabled(false);
    window.set_chat_replacement_device(false);
    window.set_chat_recovery_notice("".into());
    window.set_chat_recovery_status("".into());
    window.set_chat_recovery_check_available(false);
}

fn render_chat(window: &AccountWindow, view: ChatView) {
    use mestor_messaging::RecoveryStatus;
    use slint::{ModelRc, VecModel};
    use std::rc::Rc;

    match view {
        ChatView::Closed => {
            clear_chat(window);
            window.set_page(Page::Settings);
        }
        ChatView::Setup => {
            clear_chat(window);
            window.set_chat_setup(true);
            window.set_chat_network("Chat setup uses the verified onion service.".into());
            window.set_page(Page::Chat);
        }
        ChatView::Ready(snapshot) => {
            window.set_chat_setup(false);
            window.set_chat_title(snapshot.title.into());
            window.set_chat_fingerprint(snapshot.fingerprint.into());
            window.set_chat_network(snapshot.network.into());
            window.set_chat_verified(snapshot.verified);
            window.set_chat_selected(snapshot.selected);
            window.set_chat_writable(snapshot.writable);
            window.set_chat_read_receipts(snapshot.read_receipts);
            window.set_chat_recovery_enabled(snapshot.recovery_enabled);
            window.set_chat_replacement_device(snapshot.replacement_device);
            window.set_chat_recovery_notice(snapshot.recovery_notice.into());
            let (status, check_available) = match snapshot.recovery_status {
                RecoveryStatus::Unrequested => ("", true),
                RecoveryStatus::Waiting => (
                    "Waiting for this contact to check for retained messages.",
                    false,
                ),
                RecoveryStatus::CopyAvailable => (
                    "This contact reported a retained copy. They can choose to resend it.",
                    false,
                ),
                RecoveryStatus::NoCopyAvailable => (
                    "This contact reported no messages available for recovery.",
                    false,
                ),
                RecoveryStatus::Expired => {
                    ("The recovery check has expired. You can check again.", true)
                }
            };
            window.set_chat_recovery_status(status.into());
            window.set_chat_recovery_check_available(check_available);
            window.set_chat_can_page(snapshot.can_page);
            window.set_chat_incoming(snapshot.incoming);
            window.set_chat_reconnect_required(snapshot.reconnect_required);
            window.set_chat_introduced(snapshot.introduced);
            window.set_chat_share(snapshot.share.as_str().into());
            let peers: Vec<ChatPeer> = snapshot
                .peers
                .into_iter()
                .map(|(key, label)| ChatPeer {
                    key: key.into(),
                    label: label.into(),
                })
                .collect();
            let history: Vec<ChatMessage> = snapshot
                .history
                .into_iter()
                .map(|line| ChatMessage {
                    key: hex(line.message.as_bytes()).into(),
                    outgoing: line.outgoing,
                    recoverable: line.outgoing
                        && snapshot.recovery_candidates.contains(&line.message),
                    body: line.text.as_str().into(),
                    state: line.status.map(delivery_label).unwrap_or_default().into(),
                })
                .collect();
            window.set_chat_peers(ModelRc::from(Rc::new(VecModel::from(peers))));
            window.set_chat_history(ModelRc::from(Rc::new(VecModel::from(history))));
            window.set_page(Page::Chat);
        }
    }
}

#[cfg(test)]
mod reconnect_tests {
    use super::*;

    #[test]
    fn account_outage_schedules_a_connection_check() {
        let mut retry = Reconnect::default();
        retry.update(false, &Err(Failure::Offline));
        let first = retry.deadline.unwrap();

        retry.update(false, &Ok(View::Welcome));
        assert_eq!(retry.deadline, Some(first));

        retry.update(true, &Err(Failure::Offline));
        assert!(retry.deadline.unwrap() > first);

        retry.update(true, &Ok(View::Online));
        assert!(retry.deadline.is_none());
        assert_eq!(retry.failures, 0);
    }

    #[test]
    fn account_service_errors_keep_the_existing_schedule() {
        use mestor_protocol::error::ErrorCode;
        let mut retry = Reconnect::default();
        retry.update(false, &Err(Failure::Server(ErrorCode::Busy)));
        assert!(retry.deadline.is_none());

        retry.update(true, &Err(Failure::Server(ErrorCode::Busy)));
        assert!(retry.deadline.is_some());

        retry.update(false, &Err(Failure::Trust));
        assert!(retry.deadline.is_none());
    }
}

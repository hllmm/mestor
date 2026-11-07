use super::lifecycle::Control;
use std::{ffi::c_void, io, ptr, sync::Mutex};
use windows_sys::Win32::{
    System::Power::{
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
        PowerUnregisterSuspendResumeNotification,
    },
    UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND},
};

struct Recipient {
    token: usize,
    control: Option<Control>,
}

static RECIPIENT: Mutex<Recipient> = Mutex::new(Recipient {
    token: 0,
    control: None,
});

pub struct Subscription {
    handle: HPOWERNOTIFY,
    token: usize,
}

impl Subscription {
    pub fn register(control: Control) -> io::Result<Self> {
        let token = {
            let mut recipient = RECIPIENT
                .lock()
                .map_err(|_| io::Error::other("Power subscription unavailable"))?;
            if recipient.control.is_some() {
                return Err(io::Error::other("Power subscription already active"));
            }
            recipient.token = recipient
                .token
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Power subscription token exhausted"))?;
            recipient.control = Some(control);
            recipient.token
        };
        let mut parameters = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(on_notification),
            Context: ptr::without_provenance_mut(token),
        };
        let mut handle = ptr::null_mut();
        // The input structure describes the callback and its opaque context. The
        // callback uses a token, so even a late notification has no pointer to freed memory.
        let result = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                ptr::from_mut(&mut parameters).cast(),
                &mut handle,
            )
        };
        if result != 0 {
            clear_recipient(token);
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        // windows-sys represents the unregister API's HPOWERNOTIFY as isize.
        Ok(Self {
            handle: handle.addr() as HPOWERNOTIFY,
            token,
        })
    }
}

fn clear_recipient(token: usize) {
    if let Ok(mut recipient) = RECIPIENT.lock()
        && recipient.token == token
    {
        recipient.control = None;
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        clear_recipient(self.token);
        // This handle was returned by the matching registration API.
        let result = unsafe { PowerUnregisterSuspendResumeNotification(self.handle) };
        if result != 0 {
            eprintln!("Mestor probe: power unregistration failed ({result})");
        }
    }
}

unsafe extern "system" fn on_notification(
    context: *const c_void,
    event: u32,
    _setting: *const c_void,
) -> u32 {
    let suspended = match event {
        PBT_APMSUSPEND => true,
        // Windows sends the automatic event on wake. The later user-presence
        // notification has no effect, including if a new suspend intervened.
        PBT_APMRESUMEAUTOMATIC => false,
        _ => return 0,
    };
    if let Ok(recipient) = RECIPIENT.lock()
        && recipient.token == context.addr()
        && let Some(control) = &recipient.control
    {
        control.set_suspended(suspended);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_qa::lifecycle::attempt;
    use windows_sys::Win32::UI::WindowsAndMessaging::PBT_APMRESUMESUSPEND;

    #[tokio::test]
    async fn power_callbacks_cancel_checks_without_overriding_manual_pause() {
        let (control, mut rx) = Control::new(true);
        let subscription = Subscription::register(control.clone()).unwrap();
        let old_token = subscription.token;
        let notify = |token, event| {
            // The handler only interprets the context as an integer token.
            unsafe { on_notification(ptr::without_provenance(token), event, ptr::null()) }
        };
        let initial = *rx.borrow_and_update();
        notify(old_token, PBT_APMSUSPEND);
        assert!(
            attempt(&mut rx, std::future::ready("stale"))
                .await
                .is_none()
        );
        let sleeping = control.current();
        assert!(!sleeping.active());
        assert_eq!(sleeping.generation, initial.generation + 1);

        control.pause();
        control.resume();
        control.retry();
        assert!(control.is_current(sleeping));
        assert!(!rx.has_changed().unwrap());
        notify(old_token, PBT_APMRESUMEAUTOMATIC);
        let resumed = *rx.borrow_and_update();
        assert!(resumed.active());
        assert_eq!(resumed.generation, sleeping.generation + 1);
        notify(old_token, PBT_APMRESUMEAUTOMATIC);
        notify(old_token, PBT_APMRESUMESUSPEND);
        assert!(control.is_current(resumed));

        control.pause();
        let manual_pause = *rx.borrow_and_update();
        notify(old_token, PBT_APMSUSPEND);
        notify(old_token, PBT_APMRESUMEAUTOMATIC);
        assert!(!control.current().active());
        assert!(control.is_current(manual_pause));
        assert!(!rx.has_changed().unwrap());

        drop(subscription);
        control.resume();
        let replacement = Subscription::register(control.clone()).unwrap();
        let active = control.current();
        notify(old_token, PBT_APMSUSPEND);
        assert!(control.is_current(active));
        assert!(control.current().active());
        drop(replacement);
    }
}

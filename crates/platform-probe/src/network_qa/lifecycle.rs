#[cfg(feature = "network-qualification")]
use mestor_protocol::captcha::Turn;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    Ping,
    #[cfg(feature = "network-qualification")]
    Challenge,
    #[cfg(feature = "network-qualification")]
    Solve(Turn),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activity {
    requested_active: bool,
    #[cfg(windows)]
    suspended: bool,
    pub stopped: bool,
    pub generation: u64,
    pub check: Check,
}

impl Activity {
    pub fn active(self) -> bool {
        #[cfg(windows)]
        if self.suspended {
            return false;
        }
        self.requested_active && !self.stopped
    }
}

enum Intent {
    Active(bool),
    #[cfg(any(windows, test, feature = "network-qualification"))]
    Check(Check),
    Stop,
    #[cfg(windows)]
    Suspended(bool),
}

#[derive(Clone)]
pub struct Control(watch::Sender<Activity>);

impl Control {
    pub fn new(active: bool) -> (Self, watch::Receiver<Activity>) {
        let (tx, rx) = watch::channel(Activity {
            requested_active: active,
            #[cfg(windows)]
            suspended: false,
            stopped: false,
            generation: 1,
            check: Check::Ping,
        });
        (Self(tx), rx)
    }
    fn change(&self, intent: Intent) {
        self.0.send_if_modified(|state| {
            if state.stopped {
                return false;
            }
            let was_active = state.active();
            #[cfg(any(windows, test, feature = "network-qualification"))]
            let requested_check = matches!(intent, Intent::Check(_));
            #[cfg(not(any(windows, test, feature = "network-qualification")))]
            let requested_check = false;
            match intent {
                Intent::Active(active) => state.requested_active = active,
                #[cfg(any(windows, test, feature = "network-qualification"))]
                Intent::Check(check) if was_active => state.check = check,
                #[cfg(any(windows, test, feature = "network-qualification"))]
                Intent::Check(_) => return false,
                Intent::Stop => state.stopped = true,
                #[cfg(windows)]
                Intent::Suspended(suspended) => state.suspended = suspended,
            }
            // A change to one gate may leave the other gate closed. Remember
            // that intent without waking the worker or starting another attempt.
            if !state.stopped && state.active() == was_active && !requested_check {
                return false;
            }
            if !requested_check {
                state.check = Check::Ping;
            }
            state.generation = state.generation.checked_add(1).unwrap_or_else(|| {
                state.stopped = true;
                u64::MAX
            });
            true
        });
    }
    pub fn resume(&self) {
        self.change(Intent::Active(true));
    }
    pub fn pause(&self) {
        self.change(Intent::Active(false));
    }
    #[cfg(any(windows, test, feature = "network-qualification"))]
    pub fn retry(&self) {
        self.check(Check::Ping);
    }
    #[cfg(any(windows, test, feature = "network-qualification"))]
    pub fn check(&self, request: Check) {
        self.change(Intent::Check(request));
    }
    pub fn stop(&self) {
        self.change(Intent::Stop);
    }
    #[cfg(windows)]
    pub(super) fn set_suspended(&self, suspended: bool) {
        self.change(Intent::Suspended(suspended));
    }
    pub fn current(&self) -> Activity {
        *self.0.borrow()
    }
    pub fn is_current(&self, state: Activity) -> bool {
        let current = self.current();
        current.generation == state.generation && current.stopped == state.stopped
    }
}

/// Exactly one attempt per generation; latest lifecycle intent wins over a
/// simultaneously ready result. There is no per-event task/waiter queue.
pub async fn attempt<T>(
    rx: &mut watch::Receiver<Activity>,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! { biased;
        _ = rx.changed() => None,
        result = future => Some(result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pause_resume_burst_invalidates_inflight_result_without_losing_latest_intent() {
        let (control, mut rx) = Control::new(true);
        let original = *rx.borrow_and_update();
        control.pause();
        control.resume();
        control.retry();
        assert!(
            attempt(&mut rx, std::future::ready("stale-success"))
                .await
                .is_none()
        );
        let latest = *rx.borrow_and_update();
        assert!(latest.active() && latest.generation > original.generation);
        assert!(!control.is_current(original));
        assert_eq!(
            attempt(&mut rx, std::future::ready("fresh")).await,
            Some("fresh")
        );
    }
    #[tokio::test]
    async fn pause_cancels_pending_work_and_retry_cannot_resume_it() {
        let (control, mut rx) = Control::new(true);
        let _ = *rx.borrow_and_update();
        control.pause();
        assert!(
            attempt(&mut rx, std::future::pending::<()>())
                .await
                .is_none()
        );
        let paused = *rx.borrow_and_update();
        control.retry();
        control.pause();
        assert_eq!(control.current(), paused);
        control.stop();
        control.resume();
        control.retry();
        let stopped = control.current();
        assert!(stopped.stopped && !stopped.active() && stopped.generation > paused.generation);
    }
}

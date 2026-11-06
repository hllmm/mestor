use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activity {
    pub active: bool,
    pub stopped: bool,
    pub generation: u64,
}
#[derive(Clone)]
pub struct Control(watch::Sender<Activity>);

impl Control {
    pub fn new(active: bool) -> (Self, watch::Receiver<Activity>) {
        let (tx, rx) = watch::channel(Activity {
            active,
            stopped: false,
            generation: 1,
        });
        (Self(tx), rx)
    }
    fn change(&self, active: bool, retry: bool, stop: bool) {
        self.0.send_if_modified(|state| {
            if state.stopped
                || (!stop && !retry && state.active == active)
                || (retry && !state.active)
            {
                return false;
            }
            state.active = active && !stop;
            state.stopped = stop;
            state.generation = state.generation.checked_add(1).unwrap_or_else(|| {
                state.stopped = true;
                state.active = false;
                u64::MAX
            });
            true
        });
    }
    pub fn resume(&self) {
        self.change(true, false, false);
    }
    pub fn pause(&self) {
        self.change(false, false, false);
    }
    pub fn retry(&self) {
        self.change(true, true, false);
    }
    pub fn stop(&self) {
        self.change(false, false, true);
    }
    pub fn current(&self) -> Activity {
        *self.0.borrow()
    }
    pub fn is_current(&self, state: Activity) -> bool {
        self.current() == state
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
        assert!(latest.active && latest.generation > original.generation);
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
        assert!(stopped.stopped && !stopped.active && stopped.generation > paused.generation);
    }
}

//! Synthetic foreground lock probe with one bounded native vault operation.
use crate::ProbeWindow;
use mestor_authentication::device_storage::{DeviceProtector, DeviceSlot, DeviceVault, StoreError};
use mestor_protocol::account::FlowId;
use slint::ComponentHandle;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct Gate {
    foreground: bool,
    generation: u64,
    busy: bool,
    unlocked: bool,
    failed: bool,
}

impl Gate {
    fn lock(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.unlocked = false;
        self.failed = false;
    }

    fn foreground(&mut self, active: bool) {
        self.foreground = active;
        if !active {
            self.lock();
        }
    }

    fn toggle(&mut self) -> Option<u64> {
        if self.unlocked {
            self.lock();
            return None;
        }
        if !self.foreground || self.busy {
            return None;
        }
        self.busy = true;
        self.failed = false;
        Some(self.generation)
    }

    fn complete(&mut self, generation: u64, success: bool) {
        self.busy = false;
        if self.foreground && self.generation == generation {
            self.unlocked = success;
            self.failed = !success;
        }
    }
}

#[derive(Clone, Default)]
pub struct Control {
    gate: Arc<Mutex<Gate>>,
    view: Arc<Mutex<Option<slint::Weak<ProbeWindow>>>>,
}

impl Control {
    pub fn foreground(&self, active: bool) {
        if let Ok(mut state) = self.gate.lock() {
            state.foreground(active);
        }
        self.refresh();
    }

    fn refresh(&self) {
        let view = self.view.lock().ok().and_then(|view| view.clone());
        if let Some(view) = view {
            let control = self.clone();
            let _ = view.upgrade_in_event_loop(move |window| control.render(&window));
        }
    }

    fn render(&self, window: &ProbeWindow) {
        if let Ok(state) = self.gate.lock() {
            let status = if state.busy && state.foreground {
                "Checking the test vault…"
            } else if state.unlocked {
                "Test vault unlocked."
            } else if state.failed {
                "Test vault unavailable."
            } else {
                "Test vault locked."
            };
            window.set_vault_status(status.into());
            window.set_vault_unlocked(state.unlocked);
            window.set_vault_available(state.foreground && !state.busy);
        }
    }

    pub fn attach<P: DeviceProtector + Send + 'static>(
        &self,
        window: &ProbeWindow,
        directory: PathBuf,
        protector: P,
    ) {
        let protector = Arc::new(Mutex::new(protector));
        *self.view.lock().expect("test vault view is available") = Some(window.as_weak());
        window.set_vault_enabled(true);
        self.render(window);
        let control = self.clone();
        window.on_vault_toggle(move || {
            let ticket = control
                .gate
                .lock()
                .ok()
                .and_then(|mut state| state.toggle());
            control.refresh();
            if let Some(ticket) = ticket {
                let control = control.clone();
                let protector = Arc::clone(&protector);
                let directory = directory.clone();
                std::thread::spawn(move || {
                    let Ok(mut provider) = protector.lock() else {
                        control.complete(ticket, false);
                        return;
                    };
                    let success = verify(directory, &mut *provider).is_ok();
                    control.complete(ticket, success);
                });
            }
        });
    }

    fn complete(&self, ticket: u64, success: bool) {
        if let Ok(mut state) = self.gate.lock() {
            state.complete(ticket, success);
        }
        self.refresh();
    }
}

fn verify<P: DeviceProtector>(directory: PathBuf, protector: &mut P) -> Result<(), StoreError> {
    std::fs::create_dir_all(&directory).map_err(|_| StoreError::Io)?;
    let mut vault = DeviceVault::new(directory, protector)?;
    let seed = [0x63; 32];
    let account = FlowId::new([0x51; 16]).map_err(|_| StoreError::Invalid)?;
    let slot = DeviceSlot::for_seed([0x27; 64], account, &seed)?;
    vault.unlock();
    vault.persist(&slot, &seed)?;
    vault.verify(&slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreground_requires_fresh_unlock_and_discards_stale_success() {
        let mut gate = Gate::default();
        assert_eq!(gate.toggle(), None);
        gate.foreground(true);
        let first = gate.toggle().unwrap();
        gate.foreground(false);
        gate.foreground(true);
        assert_eq!(gate.toggle(), None);
        gate.complete(first, true);
        assert!(!gate.unlocked);
        let current = gate.toggle().unwrap();
        gate.complete(current, true);
        assert!(gate.unlocked);
        assert_eq!(gate.toggle(), None);
        assert!(!gate.unlocked);
    }
}

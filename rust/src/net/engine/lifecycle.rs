use std::sync::{
    atomic::{AtomicU8, Ordering::*},
    Condvar, Mutex,
};
use std::thread::{self, ThreadId};

const NEW: u8 = 0;
const STARTING: u8 = 1;
const RUNNING: u8 = 2;
const STOPPING: u8 = 3;
const STOPPED: u8 = 4;

/// One engine instance per UI generation. STOPPED is terminal.
#[derive(Default)]
pub(super) struct EngineLifecycle {
    phase: AtomicU8,
    owner: Mutex<Option<ThreadId>>,
    done: Condvar,
}

impl EngineLifecycle {
    pub(super) fn launch(
        &self,
        name: String,
        run: impl FnOnce() + Send + 'static,
    ) -> Result<(), String> {
        let mut owner = self.owner.lock().unwrap();
        self.phase
            .compare_exchange(NEW, STARTING, AcqRel, Acquire)
            .map_err(|_| "Engine already started or stopped".to_string())?;
        match thread::Builder::new().name(name).spawn(run) {
            Ok(jh) => {
                *owner = Some(jh.thread().id());
                Ok(())
            }
            Err(e) => {
                self.phase.store(STOPPED, Release);
                Err(e.to_string())
            }
        }
    }

    pub(super) fn activate(&self) -> bool {
        self.phase
            .compare_exchange(STARTING, RUNNING, AcqRel, Acquire)
            .is_ok()
    }
    pub(super) fn running(&self) -> bool {
        self.phase.load(Acquire) == RUNNING
    }
    pub(super) fn cancelled(&self) -> bool {
        self.phase.load(Acquire) >= STOPPING
    }
    pub(super) fn cancel(&self) -> bool {
        self.phase
            .fetch_update(AcqRel, Acquire, |p| match p {
                NEW => Some(STOPPED),
                STARTING | RUNNING => Some(STOPPING),
                _ => None,
            })
            .is_ok()
    }
    pub(super) fn finish(&self) {
        let mut owner = self.owner.lock().unwrap();
        self.phase.store(STOPPED, Release);
        *owner = None;
        self.done.notify_all();
    }
    pub(super) fn wait(&self) {
        let mut owner = self.owner.lock().unwrap();
        while owner.is_some() && *owner != Some(thread::current().id()) {
            owner = self.done.wait(owner).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    #[test]
    fn cancel_during_start_or_receive() {
        for i in 0..100 {
            let state = Arc::new(EngineLifecycle::default());
            let gate = Arc::new(Barrier::new(2));
            let (s, g) = (state.clone(), gate.clone());
            state
                .launch("lifecycle-test".into(), move || {
                    if i % 2 == 0 {
                        assert!(s.activate());
                    }
                    g.wait();
                    g.wait();
                    assert!(!s.activate());
                    s.finish();
                })
                .unwrap();
            gate.wait();
            assert!(state.cancel());
            assert!(!state.cancel());
            gate.wait();
            state.wait();
            assert!(!state.running());
            assert!(state.launch("restart".into(), || {}).is_err());
        }
    }
}

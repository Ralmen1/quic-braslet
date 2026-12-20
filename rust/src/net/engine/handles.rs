use super::*;
use std::thread::{Builder, JoinHandle};

struct Worker {
    handle: isize,
    thread: JoinHandle<()>,
}
impl Worker {
    fn drain(self, dll: &WinDivertDll) {
        let shutdown = dll.shutdown_recv(self.handle);
        if !shutdown {
            dll.close_raw(self.handle);
        }
        let _ = self.thread.join();
        if shutdown {
            dll.close_raw(self.handle);
        }
    }
}

struct Slot {
    generation: u64,
    priority: i16,
    worker: Option<Worker>,
}

pub(super) struct HandleManager {
    slot: Mutex<Slot>,
    base: i16,
    name: &'static str,
}

impl HandleManager {
    pub(super) fn new(base: i16, name: &'static str) -> Self {
        Self {
            slot: Mutex::new(Slot {
                generation: 0,
                priority: base,
                worker: None,
            }),
            base,
            name,
        }
    }
    pub(super) fn active(&self) -> bool {
        self.slot
            .lock()
            .unwrap()
            .worker
            .as_ref()
            .is_some_and(|w| !w.thread.is_finished())
    }
    pub(super) fn stop(&self, dll: &WinDivertDll) {
        let worker = self.slot.lock().unwrap().worker.take();
        if let Some(w) = worker {
            w.drain(dll);
        }
    }
    pub(super) fn sync<T>(
        &self,
        engine: &Arc<BrasletEngine>,
        rt: &Arc<EngineRuntime>,
        snapshot: impl FnOnce() -> (u64, Vec<T>),
        filter: impl FnOnce(&[T]) -> Option<String>,
        receive: fn(Arc<BrasletEngine>, Arc<EngineRuntime>, isize),
    ) {
        let mut slot = self.slot.lock().unwrap();
        if !engine.lifecycle.running() {
            return;
        }
        let (generation, items) = snapshot();
        if generation == slot.generation
            && slot.worker.is_none() == items.is_empty()
            && !slot.worker.as_ref().is_some_and(|w| w.thread.is_finished())
        {
            return;
        }
        // Publish only a fully constructed replacement. A failed open/spawn
        // leaves both the previous generation and its receiver intact.
        let replacement = if let Some(flt) = filter(&items) {
            let priority = if slot.priority == self.base {
                self.base + 1
            } else {
                self.base
            };
            let Ok(handle) =
                rt.dll
                    .open(&flt, WINDIVERT_LAYER_NETWORK, priority, WINDIVERT_FLAG_NONE)
            else {
                return;
            };
            if !engine.lifecycle.running() {
                rt.dll.close(handle);
                return;
            }
            let (me, r) = (engine.clone(), rt.clone());
            let thread = match start_receiver(
                handle,
                || {
                    Builder::new()
                        .name(self.name.into())
                        .spawn(move || receive(me, r, handle))
                },
                |h| rt.dll.close(h),
            ) {
                Ok(t) => t,
                Err(e) => {
                    drop(slot);
                    engine.log(&format!("{}: {e}", self.name));
                    return;
                }
            };
            slot.priority = priority;
            Some(Worker { handle, thread })
        } else {
            None
        };
        slot.generation = generation;
        let old = std::mem::replace(&mut slot.worker, replacement);
        // Keep priority reuse serialized until the retiring receiver is gone.
        // None of the receivers rebuilds its own slot.
        if let Some(w) = old {
            w.drain(&rt.dll);
        }
        drop(slot);
    }
}

fn start_receiver<T>(
    handle: isize,
    spawn: impl FnOnce() -> std::io::Result<T>,
    close: impl FnOnce(isize),
) -> std::io::Result<T> {
    spawn().inspect_err(|_| close(handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_receiver_closes_only_candidate() {
        let mut closed = Vec::new();
        let err = start_receiver::<()>(
            42,
            || Err(std::io::Error::other("spawn")),
            |h| closed.push(h),
        );
        assert!(err.is_err());
        start_receiver(43, || Ok(()), |h| closed.push(h)).unwrap();
        assert_eq!(closed, vec![42]);
    }
}

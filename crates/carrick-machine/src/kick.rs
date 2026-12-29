//! Getting a CPU out of its run loop from another thread, shared across hypervisor adapters.
//!
//! ```text
//! kicker: wanted = true, then lock entry and interrupt the target
//! CPU:    take the signal (if any), then read `wanted`
//! ```
//!
//! Several kicks may merge into one stop, and whoever gets it sees what each kicker did before. So all of
//! them must belong to one chain: `wanted` is only ever swapped. A plain store would cut off the kick that
//! came before it.
//!
//! Keeping the target behind an `Arc` and clearing it from a thread-local `Drop` guard ensures
//! that even if a CPU handle is leaked (`std::mem::forget`), a later kick cannot reach a recycled
//! thread id or CPU handle.
use carrick_wire::wrong;
use std::{
    cell::RefCell,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering::SeqCst, fence},
    },
};

trait Clear {
    fn id(&self) -> usize;
    fn clear(&self);
}
impl<T> Clear for Arc<Mutex<Option<T>>> {
    fn id(&self) -> usize {
        Arc::as_ptr(self) as usize
    }
    fn clear(&self) {
        *self.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

struct ClearOnExit(Vec<Box<dyn Clear>>);
impl Drop for ClearOnExit {
    fn drop(&mut self) {
        for slot in self.0.drain(..) {
            slot.clear();
        }
    }
}
thread_local! {
    static REGISTERED: RefCell<ClearOnExit> = const { RefCell::new(ClearOnExit(Vec::new())) };
}

/// A thread tried to listen for a second CPU while already listening for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlreadyListening;

/// Shared kick state for one CPU. An adapter supplies only the call that interrupts `T`
/// (e.g. `pthread_kill` for KVM, `hv_vcpus_exit` for HVF).
pub struct Kick<T: Copy + Send + 'static> {
    wanted: AtomicBool,
    entry: Arc<Mutex<Option<T>>>,
}
impl<T: Copy + Send + 'static> Default for Kick<T> {
    fn default() -> Self {
        Kick::new()
    }
}
impl<T: Copy + Send + 'static> Kick<T> {
    pub fn new() -> Kick<T> {
        Kick {
            wanted: AtomicBool::new(false),
            entry: Arc::default(),
        }
    }
    fn entry(&self) -> MutexGuard<'_, Option<T>> {
        self.entry.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Marks this CPU kicked and, if a thread is listening, calls `interrupt` while holding the
    /// entry lock so the target cannot finish exiting mid-call.
    pub fn send(&self, interrupt: impl FnOnce(T)) {
        let late = wrong!(KickBeforeItsReason);
        if !late {
            self.wanted.swap(true, SeqCst);
        }
        if let Some(target) = *self.entry() {
            // The CPU may stop because of this call, so `wanted` has to be there before it.
            fence(SeqCst);
            interrupt(target);
        }
        if late {
            self.wanted.swap(true, SeqCst);
        }
    }
    /// Makes the CPU come out for a [look](crate::LooksAtCpus::come_out), and wants nothing else of it. `interrupt` runs as it does in
    /// [`send`](Kick::send). `false` if nobody listens.
    pub fn only_interrupt(&self, interrupt: impl FnOnce(T)) -> bool {
        let entry = self.entry();
        if wrong!(ALookLetsGoFirst) {
            let target = *entry;
            drop(entry);
            return target.map(interrupt).is_some();
        }
        entry.map(interrupt).is_some()
    }
    /// Takes the pending kick flag, if set.
    pub fn wanted(&self) -> bool {
        self.wanted.swap(false, SeqCst)
    }
    /// Registers the calling thread's target `T`. A thread-local guard clears it at thread exit
    /// even if the caller never runs [`Kick::stop_listening`]. Refuses if this `Kick` already has a
    /// listener, or if this thread already listens for a CPU (dropping one would restore an earlier
    /// signal mask while the other runs).
    pub fn listen(&self, target: T) -> Result<(), AlreadyListening> {
        let mut entry = self.entry();
        if entry.is_some() {
            return Err(AlreadyListening);
        }
        let slot: Box<dyn Clear> = Box::new(self.entry.clone());
        let added = REGISTERED.with(|reg| {
            let mut list = reg.borrow_mut();
            if !list.0.is_empty() {
                return false;
            }
            list.0.push(slot);
            true
        });
        if !added {
            return Err(AlreadyListening);
        }
        *entry = Some(target);
        Ok(())
    }
    /// Clears the target and unregisters the thread-exit guard.
    pub fn stop_listening(&self) {
        *self.entry() = None;
        let id = Arc::as_ptr(&self.entry) as usize;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a thread that is ending may have dropped the list already"
        )]
        let _ = REGISTERED.try_with(|reg| reg.borrow_mut().0.retain(|slot| slot.id() != id));
    }
}

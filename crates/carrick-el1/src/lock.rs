//! SpinLock for in-guest synchronization.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// One step of a wait a guest CPU spins through with interrupts masked.
///
/// A CPU waiting like this still owes its peers the acknowledgements only
/// it can give. On x86 a CPU that edits a shared address space waits for
/// every CPU running that space to acknowledge the TLB shootdown; a peer
/// spinning on a lock the editor holds, interrupts masked, would never
/// take the IPI, and both CPUs would wait on each other until the editor's
/// five-second acknowledgement bound ends the run (#3860, the class in
/// #3226). So the waiter takes this step, which is the hardware CPU's own
/// ([`crate::substrate::sched::ThreadCpu::masked_wait_relax`]): x86 serves
/// the published shootdowns; AArch64 invalidates by broadcast TLBI, which
/// needs no acknowledgement, and only spins. A host build has no peer CPU
/// to answer.
#[inline]
pub fn masked_wait_relax() {
    #[cfg(target_os = "none")]
    crate::substrate::sched::ThreadCpu::masked_wait_relax(
        &mut crate::substrate::sched::hw::HardwareCpu,
    );
    #[cfg(not(target_os = "none"))]
    core::hint::spin_loop();
}

pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: acquiring the atomic lock is the only way to access the data;
// ownership of the protected value may move between guest CPUs when T: Send.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: moving a lock transfers its exclusively owned data when T: Send.
unsafe impl<T: Send> Send for SpinLock<T> {}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

/// A spinlock held with local interrupts masked until the lock is released.
/// Field order is intentional: Rust drops `lock` before `irq`.
pub struct IrqSpinGuard<'a, T> {
    lock: SpinLockGuard<'a, T>,
    _irq: crate::substrate::sched::hw::IrqGuard,
}

#[cfg(all(test, not(target_os = "none")))]
mod test_contention_observer {
    use core::cell::RefCell;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    type Slot = Option<(usize, Arc<AtomicUsize>)>;

    std::thread_local! {
        static OBSERVER: RefCell<Slot> = const { RefCell::new(None) };
    }

    pub(crate) struct ContentionObserverGuard {
        previous: Slot,
    }

    impl Drop for ContentionObserverGuard {
        fn drop(&mut self) {
            OBSERVER.with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    pub(crate) fn install(lock_addr: usize, counter: Arc<AtomicUsize>) -> ContentionObserverGuard {
        let previous = OBSERVER.with(|slot| slot.borrow_mut().replace((lock_addr, counter)));
        ContentionObserverGuard { previous }
    }

    pub(crate) fn note(lock_addr: usize) {
        OBSERVER.with(|slot| {
            if let Some((target_addr, counter)) = slot.borrow().as_ref()
                && *target_addr == lock_addr
            {
                counter.fetch_add(1, Ordering::Release);
            }
        });
    }
}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    #[cfg(any(test, feature = "host-test"))]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| SpinLockGuard { lock: self })
    }

    #[cfg(all(test, not(target_os = "none")))]
    pub(crate) fn observe_contention(
        &self,
        counter: std::sync::Arc<core::sync::atomic::AtomicUsize>,
    ) -> test_contention_observer::ContentionObserverGuard {
        test_contention_observer::install(core::ptr::from_ref(self) as usize, counter)
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        #[cfg(all(test, not(target_os = "none")))]
        let mut noted_contention = false;
        while self.locked.swap(true, Ordering::Acquire) {
            #[cfg(all(test, not(target_os = "none")))]
            if !noted_contention {
                noted_contention = true;
                test_contention_observer::note(core::ptr::from_ref(self) as usize);
            }
            while self.locked.load(Ordering::Relaxed) {
                masked_wait_relax();
            }
        }
        SpinLockGuard { lock: self }
    }

    pub fn lock_irqsave(&self) -> IrqSpinGuard<'_, T> {
        let irq = crate::substrate::sched::hw::disable_irq_save();
        let lock = self.lock();
        IrqSpinGuard { lock, _irq: irq }
    }
}

impl<T> Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.lock
    }
}

impl<T> DerefMut for IrqSpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.lock
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: this guard owns the exclusive lock until Drop releases it.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: this guard owns the exclusive lock and &mut self is unique.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spinlock_mutual_exclusion() {
        let lock = SpinLock::new(42);
        {
            let mut guard = lock.lock();
            assert_eq!(*guard, 42);
            *guard = 100;
        }
        {
            let guard = lock.lock();
            assert_eq!(*guard, 100);
        }
    }
}

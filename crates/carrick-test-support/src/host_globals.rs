//! A lease on the host process globals that VM-free tests publish.
//!
//! A carrier publishes the host address of its EL1 region in one
//! process-wide word (`carrick_el1_abi::record_el1_region_host_ptr`), and
//! production readers such as `signal_ingress_host` reach the region
//! through it. One process has one carrier, so production never races on it.
//! A test binary runs many tests at once, though, and each test that
//! publishes a synthetic region replaces every other test's region. The test
//! that loses then reads or writes through a freed region (#3674).
//!
//! [`HostGlobalsLease`] is the one way a test publishes that word: it holds
//! a process-wide lock for its lifetime, and [`PublishedEl1Region`] borrows
//! it. A test that holds no lease cannot publish, and two tests that publish
//! cannot overlap. Each test binary links its own copy of this lock.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::sync::{Mutex, MutexGuard, PoisonError};

static HOST_GLOBALS: Mutex<()> = Mutex::new(());

std::thread_local! {
    /// This thread's hold on [`HOST_GLOBALS`] and how many leases share it.
    static HELD: RefCell<Option<MutexGuard<'static, ()>>> = const { RefCell::new(None) };
    static LEASES: Cell<usize> = const { Cell::new(0) };
}

/// Exclusive custody of this test binary's host process globals.
///
/// Acquire it before publishing an EL1 region or driving production code
/// that reads the published region. Leases nest on one thread: a helper that
/// needs custody acquires its own while its caller already holds one, and
/// the lock is released when the thread's last lease drops, in any order.
/// A panicking holder releases it; the next holder still finds the word
/// empty because [`PublishedEl1Region`] clears it on unwind.
#[must_use = "the lease protects the host globals only while it is held"]
pub struct HostGlobalsLease {
    /// Custody belongs to the acquiring thread.
    _thread: PhantomData<*const ()>,
}

impl HostGlobalsLease {
    /// Wait for every other thread's leases to drop.
    pub fn acquire() -> Self {
        if LEASES.get() == 0 {
            let guard = HOST_GLOBALS.lock().unwrap_or_else(PoisonError::into_inner);
            let leaked = carrick_el1_abi::get_el1_region_host_ptr();
            assert_eq!(
                leaked, 0,
                "an EL1 region {leaked:#x} is published without a HostGlobalsLease"
            );
            HELD.with_borrow_mut(|held| *held = Some(guard));
        }
        LEASES.set(LEASES.get() + 1);
        Self {
            _thread: PhantomData,
        }
    }

    /// Publish `region` as this process's EL1 region while the returned
    /// publication lives. `region` must address `EL1_REGION_SIZE` bytes that
    /// outlive the publication; readers dereference it.
    pub fn publish_el1_region(&self, region: *const u8) -> PublishedEl1Region<'_> {
        let address = region as usize;
        assert_ne!(address, 0, "a published EL1 region must be mapped");
        let previous = carrick_el1_abi::get_el1_region_host_ptr();
        assert_eq!(
            previous, 0,
            "EL1 region {previous:#x} is still published; drop its publication first"
        );
        carrick_el1_abi::record_el1_region_host_ptr(address);
        PublishedEl1Region {
            address,
            _lease: PhantomData,
        }
    }

    /// Lend this lease's custody to threads scoped inside it.
    ///
    /// A test that runs several threads at once (a worker pool, say) holds
    /// one lease on its own thread and hands each worker a share, so the
    /// workers run concurrently inside its custody instead of queueing on
    /// the lock. A share borrows the lease, so it cannot outlive it or reach
    /// an unscoped thread.
    pub fn share(&self) -> SharedHostGlobals<'_> {
        SharedHostGlobals {
            _lease: PhantomData,
        }
    }
}

/// Proof that some thread holds a [`HostGlobalsLease`] for at least `'lease`.
///
/// Only [`HostGlobalsLease::share`] makes one. It is `Copy`, `Send` and
/// `Sync`, so scoped worker threads can carry it; it never acquires or
/// releases the lock itself.
#[derive(Clone, Copy)]
pub struct SharedHostGlobals<'lease> {
    _lease: PhantomData<&'lease ()>,
}

impl Drop for HostGlobalsLease {
    fn drop(&mut self) {
        let remaining = LEASES.get() - 1;
        LEASES.set(remaining);
        if remaining == 0 {
            drop(HELD.with_borrow_mut(Option::take));
        }
    }
}

/// One EL1 region published under a [`HostGlobalsLease`].
///
/// Dropping it withdraws the region, so the next publication (by this test
/// or the next lease holder) starts from an empty word.
#[must_use = "dropping the publication withdraws the region at once"]
pub struct PublishedEl1Region<'lease> {
    address: usize,
    _lease: PhantomData<&'lease HostGlobalsLease>,
}

impl PublishedEl1Region<'_> {
    /// The published host address.
    pub fn address(&self) -> usize {
        self.address
    }
}

impl Drop for PublishedEl1Region<'_> {
    fn drop(&mut self) {
        let withdrawn = carrick_el1_abi::clear_el1_region_host_ptr_if(self.address);
        assert!(
            withdrawn || std::thread::panicking(),
            "EL1 region {:#x} was replaced while leased: {:#x} is published",
            self.address,
            carrick_el1_abi::get_el1_region_host_ptr()
        );
    }
}

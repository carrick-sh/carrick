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

//!
//! The lease orders publishers; it does not stop a test that holds no lease
//! from driving production code that reads the word. Such a reader can still
//! be inside another test's region when that test withdraws and drops it
//! (#4063). So a publication also shares ownership of its mapping: the lease
//! installs this module's sampler (`carrick_el1_abi::sample_el1_region_host`),
//! which reads the word and the publication's [`ZeroedPagesPin`] under one
//! lock, and a withdrawal clears both under that lock. A reader that keeps
//! the sample keeps the region mapped after the fixture is gone, and a reader
//! that samples after the withdrawal finds no region. A region the lease
//! cannot own (anything but the base of a `ZeroedPages` mapping) is refused.

use carrick_el1_abi::{El1RegionHostSample, El1RegionMappingPin};
use carrick_zeroed_pages::{ZeroedPages, ZeroedPagesPin};
use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

static HOST_GLOBALS: Mutex<()> = Mutex::new(());

/// The mapping ownership of the publication made through a lease, keyed by
/// its address. Every store and clear of the word a lease makes happens
/// under this lock, and so does every sample.
static PUBLISHED_MAPPING: Mutex<Option<(usize, Arc<ZeroedPagesPin>)>> = Mutex::new(None);

static INSTALL_SAMPLER: std::sync::Once = std::sync::Once::new();

/// Read the word and the publication's mapping ownership in one step.
fn sample_published_region() -> El1RegionHostSample {
    let published = PUBLISHED_MAPPING
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let ptr = carrick_el1_abi::get_el1_region_host_ptr();
    let mapping = published
        .as_ref()
        .filter(|(address, _)| *address == ptr)
        .map(|(_, pin)| Arc::clone(pin) as El1RegionMappingPin);
    El1RegionHostSample { ptr, mapping }
}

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
            // Once per process, from this one site: the installer compares
            // function addresses, and one site names one address.
            INSTALL_SAMPLER.call_once(|| {
                // SAFETY: `sample_published_region` reads the word and the
                // publication's pin under `PUBLISHED_MAPPING`, the lock every
                // lease publication and withdrawal takes. It pairs a pin only
                // with the address it was published for, and
                // `publish_el1_region` publishes only the base of a
                // `ZeroedPages` mapping of at least `EL1_REGION_SIZE` bytes,
                // whose pin keeps it mapped. Any other address it returns was
                // stored by a raw publisher, which keeps its region mapped
                // until it withdraws the word.
                unsafe {
                    carrick_el1_abi::install_el1_region_host_sampler(sample_published_region);
                }
            });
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
    ///
    /// `region` must be the base of a [`ZeroedPages`] mapping (a
    /// [`crate::TestEl1Region`] or another fixture built on one). The
    /// publication shares that mapping's ownership with every reader that
    /// samples it, so a reader still inside the region when the fixture
    /// drops it reads mapped memory (#4063).
    ///
    /// # Panics
    ///
    /// When `region` is not such a base (heap or stack storage, an interior
    /// address): the lease could not keep it mapped for a late reader. When
    /// another region is still published.
    pub fn publish_el1_region(&self, region: *const u8) -> PublishedEl1Region<'_> {
        let address = region as usize;
        assert_ne!(address, 0, "a published EL1 region must be mapped");
        let mapping = ZeroedPages::retain_at(region);
        assert!(
            mapping.is_some(),
            "EL1 region {address:#x} is not the base of a ZeroedPages mapping: \
             publish a TestEl1Region, whose mapping the lease can share with readers"
        );
        // Readers address the whole region through the pin: a shorter
        // mapping would leave the residency table outside what it keeps.
        let mapped = mapping.as_ref().map_or(0, ZeroedPagesPin::len);
        assert!(
            mapped >= carrick_el1_abi::EL1_REGION_SIZE as usize,
            "EL1 region {address:#x} maps {mapped:#x} bytes, short of the \
             {:#x}-byte EL1 region readers address",
            carrick_el1_abi::EL1_REGION_SIZE
        );
        let mut published = PUBLISHED_MAPPING
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let previous = carrick_el1_abi::get_el1_region_host_ptr();
        assert_eq!(
            previous, 0,
            "EL1 region {previous:#x} is still published; drop its publication first"
        );
        *published = mapping.map(|pin| (address, Arc::new(pin)));
        carrick_el1_abi::record_el1_region_host_ptr(address);
        drop(published);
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
        // Clear the word and the shared ownership in one step against every
        // sample; the publication's own share drops after the lock.
        let mut published = PUBLISHED_MAPPING
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let withdrawn = carrick_el1_abi::clear_el1_region_host_ptr_if(self.address);
        let share = if published
            .as_ref()
            .is_some_and(|(address, _)| *address == self.address)
        {
            published.take()
        } else {
            None
        };
        drop(published);
        drop(share);
        assert!(
            withdrawn || std::thread::panicking(),
            "EL1 region {:#x} was replaced while leased: {:#x} is published",
            self.address,
            carrick_el1_abi::get_el1_region_host_ptr()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestEl1Region;

    /// A sample of a fixture publication carries the fixture's mapping, and
    /// the withdrawal ends both the address and the ownership for new samples
    /// while an earlier sample keeps the bytes mapped (#4063).
    #[test]
    fn a_sample_shares_the_published_mapping_until_it_drops() {
        let lease = HostGlobalsLease::acquire();
        let mut region = TestEl1Region::zeroed();
        let base = region.as_mut_ptr();
        const MARK: usize = 0x07ff_f123;
        // SAFETY: inside the exclusively owned region.
        unsafe { base.add(MARK).write(0xC3) };
        let publication = lease.publish_el1_region(base);
        let held = carrick_el1_abi::sample_el1_region_host();
        assert_eq!(held.ptr, base as usize);
        let held_mapping = held
            .mapping
            .expect("a fixture publication shares its mapping");
        drop(publication);
        let after = carrick_el1_abi::sample_el1_region_host();
        assert_eq!(after.ptr, 0);
        assert!(after.mapping.is_none());
        drop(region);
        // SAFETY: `held_mapping` keeps the withdrawn region mapped.
        assert_eq!(unsafe { base.add(MARK).read() }, 0xC3);
        assert!(ZeroedPages::retain_at(base).is_some());
        drop(held_mapping);
        assert!(
            ZeroedPages::retain_at(base).is_none(),
            "the last sample dropped, so the fixture's range is gone"
        );
    }

    /// The lease refuses a region it cannot own, and the refusal publishes
    /// nothing: heap storage and an interior address are both turned away.
    #[test]
    fn a_region_the_lease_cannot_own_is_refused() {
        let lease = HostGlobalsLease::acquire();
        let heap = vec![0u8; 4096].into_boxed_slice();
        let owned = TestEl1Region::zeroed();
        for foreign in [heap.as_ptr(), owned.as_ptr().wrapping_add(4096)] {
            let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _publication = lease.publish_el1_region(foreign);
            }));
            let message = *refused
                .expect_err("an unowned region must be refused")
                .downcast::<String>()
                .expect("a formatted refusal");
            assert!(
                message.contains("is not the base of a ZeroedPages mapping"),
                "{message}"
            );
            let sample = carrick_el1_abi::sample_el1_region_host();
            assert_eq!(sample.ptr, 0, "the refusal published nothing");
            assert!(sample.mapping.is_none());
        }
        // The lease still publishes a region it can own.
        let publication = lease.publish_el1_region(owned.as_ptr());
        assert!(carrick_el1_abi::sample_el1_region_host().mapping.is_some());
        drop(publication);
    }

    /// A mapping shorter than the EL1 region is refused, and the refusal
    /// publishes nothing: its pin could not keep the residency table mapped
    /// (#4064 review P1-1).
    #[test]
    fn a_mapping_shorter_than_the_region_is_refused() {
        let lease = HostGlobalsLease::acquire();
        let short = ZeroedPages::new(carrick_el1_abi::EL1_REGION_SIZE as usize - 4096);
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _publication = lease.publish_el1_region(short.as_ptr());
        }));
        let message = *refused
            .expect_err("a short mapping must be refused")
            .downcast::<String>()
            .expect("a formatted refusal");
        assert!(message.contains("short of the"), "{message}");
        let sample = carrick_el1_abi::sample_el1_region_host();
        assert_eq!(sample.ptr, 0, "the refusal published nothing");
        assert!(sample.mapping.is_none());
        // A full-length region still publishes.
        let full = crate::TestEl1Region::zeroed();
        let publication = lease.publish_el1_region(full.as_ptr());
        assert!(carrick_el1_abi::sample_el1_region_host().mapping.is_some());
        drop(publication);
    }

    /// A sample never pairs one address with another region's mapping: when
    /// a raw publisher replaces the word under a live publication, the
    /// sample reports the raw address with no ownership.
    #[test]
    fn a_sample_binds_the_mapping_to_its_own_address() {
        let lease = HostGlobalsLease::acquire();
        let owned = TestEl1Region::zeroed();
        let other = TestEl1Region::zeroed();
        let publication = lease.publish_el1_region(owned.as_ptr());
        carrick_el1_abi::record_el1_region_host_ptr(other.as_ptr() as usize);
        let raw = carrick_el1_abi::sample_el1_region_host();
        assert_eq!(raw.ptr, other.as_ptr() as usize);
        assert!(raw.mapping.is_none());
        carrick_el1_abi::record_el1_region_host_ptr(owned.as_ptr() as usize);
        let restored = carrick_el1_abi::sample_el1_region_host();
        assert_eq!(restored.ptr, owned.as_ptr() as usize);
        assert!(restored.mapping.is_some());
        drop(restored);
        drop(publication);
    }

    /// A second publisher kind cannot replace the lease's sampler: its
    /// withdrawals would not be ordered against the lease's samples.
    #[test]
    #[should_panic(expected = "a different EL1 region host sampler is already installed")]
    fn a_different_sampler_is_refused() {
        fn other() -> El1RegionHostSample {
            El1RegionHostSample {
                ptr: 0,
                mapping: None,
            }
        }
        drop(HostGlobalsLease::acquire());
        // SAFETY: `other` only ever reports that no region is published.
        unsafe { carrick_el1_abi::install_el1_region_host_sampler(other) };
    }
}
